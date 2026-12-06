// SPDX-License-Identifier: GPL-3.0-or-later
#![allow(clippy::too_many_arguments)]

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;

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

fn trim_cstr(raw: &[u8]) -> Vec<u8> {
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    raw[..end].to_vec()
}

fn trim_ascii_right_spaces(raw: &[u8]) -> Vec<u8> {
    let mut end = raw.len();
    while end > 0 && (raw[end - 1] == b' ' || raw[end - 1] == 0) {
        end -= 1;
    }
    raw[..end].to_vec()
}

fn format_uuid_bytes(u: &[u8; 16]) -> Vec<u8> {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        u[0], u[1], u[2], u[3], u[4], u[5], u[6], u[7],
        u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]
    )
    .into_bytes()
}

fn format_guid_le(u: &[u8; 16]) -> Vec<u8> {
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

fn read_exact_at<F>(read_at: &mut F, offset: u64, out: &mut [u8]) -> usize
where
    F: FnMut(u64, &mut [u8]) -> usize,
{
    out.fill(0);
    read_at(offset, out)
}

pub fn probe_superblocks<F>(
    size: u64,
    hidden: &[(u64, u64)],
    mut read_at: F,
) -> Vec<SuperblockSig>
where
    F: FnMut(u64, &mut [u8]) -> usize,
{
    let mut out = Vec::new();
    if size < 512 {
        return out;
    }

    // LUKS header at 0
    {
        let mut buf = [0u8; 256];
        let n = read_exact_at(&mut read_at, 0, &mut buf);
        if n >= 168 && &buf[0..6] == b"LUKS\xba\xbe" && !is_hidden(hidden, 0, 6) {
            let ver = u16::from_be_bytes([buf[6], buf[7]]);
            out.push(SuperblockSig {
                usage: b"crypto",
                fs_type: b"crypto_LUKS",
                magic_offset: 0,
                magic_bytes: buf[0..6].to_vec(),
                label: Vec::new(),
                uuid: if ver == 1 {
                    trim_cstr(&buf[168.min(n)..208.min(n)])
                } else {
                    Vec::new()
                },
                version: format!("{ver}").into_bytes(),
                sec_type: Vec::new(),
                block_size: 4096,
            });
        }
    }

    // Swap signatures at page_size - 10
    for pg in [4096u64, 8192, 16384, 65536] {
        let sig_off = pg - 10;
        if size >= pg && !is_hidden(hidden, sig_off, 10) {
            let mut tail = [0u8; 10];
            if read_exact_at(&mut read_at, sig_off, &mut tail) == 10 {
                if &tail == b"SWAPSPACE2" || &tail == b"SWAP-SPACE" {
                    let mut hdr = [0u8; 1536];
                    let hn = read_exact_at(&mut read_at, 0, &mut hdr);
                    let mut uuid = Vec::new();
                    let mut label = Vec::new();
                    if &tail == b"SWAPSPACE2" && hn >= 1068 {
                        let u: [u8; 16] = hdr[1036..1052].try_into().unwrap_or([0u8; 16]);
                        if u != [0u8; 16] {
                            uuid = format_uuid_bytes(&u);
                        }
                        label = trim_cstr(&hdr[1052..1068]);
                    }
                    out.push(SuperblockSig {
                        usage: b"other",
                        fs_type: b"swap",
                        magic_offset: sig_off,
                        magic_bytes: tail.to_vec(),
                        label,
                        uuid,
                        version: if &tail == b"SWAPSPACE2" { b"1".to_vec() } else { b"0".to_vec() },
                        sec_type: Vec::new(),
                        block_size: pg,
                    });
                    break;
                } else if &tail[..9] == b"S1SUSPEND" || &tail[..9] == b"S2SUSPEND" {
                    out.push(SuperblockSig {
                        usage: b"other",
                        fs_type: b"swsuspend",
                        magic_offset: sig_off,
                        magic_bytes: tail[..9].to_vec(),
                        label: Vec::new(),
                        uuid: Vec::new(),
                        version: Vec::new(),
                        sec_type: Vec::new(),
                        block_size: pg,
                    });
                    break;
                }
            }
        }
    }

    // XFS at 0
    {
        let mut buf = [0u8; 128];
        if read_exact_at(&mut read_at, 0, &mut buf) >= 120
            && &buf[0..4] == b"XFSB"
            && !is_hidden(hidden, 0, 4)
        {
            let bsize = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
            if bsize >= 512 && bsize.is_power_of_two() {
                let mut u = [0u8; 16];
                u.copy_from_slice(&buf[32..48]);
                out.push(SuperblockSig {
                    usage: b"filesystem",
                    fs_type: b"xfs",
                    magic_offset: 0,
                    magic_bytes: b"XFSB".to_vec(),
                    label: trim_cstr(&buf[108..120]),
                    uuid: format_uuid_bytes(&u),
                    version: Vec::new(),
                    sec_type: Vec::new(),
                    block_size: u64::from(bsize),
                });
            }
        }
    }

    // Btrfs at 0x10040
    if size >= 0x10100 && !is_hidden(hidden, 0x10040, 8) {
        let mut buf = [0u8; 0x200];
        if read_exact_at(&mut read_at, 0x10000, &mut buf) >= 0x130 && &buf[0x40..0x48] == b"_BHRfS_M" {
            let mut u = [0u8; 16];
            u.copy_from_slice(&buf[0x20..0x30]);
            let label = trim_cstr(&buf[0x12b..0x12b + 256.min(buf.len() - 0x12b)]);
            out.push(SuperblockSig {
                usage: b"filesystem",
                fs_type: b"btrfs",
                magic_offset: 0x10040,
                magic_bytes: b"_BHRfS_M".to_vec(),
                label,
                uuid: format_uuid_bytes(&u),
                version: Vec::new(),
                sec_type: Vec::new(),
                block_size: 4096,
            });
        }
    }

    // ext2/ext3/ext4 at 0x400 + 0x38 = 0x438
    if size >= 2048 && !is_hidden(hidden, 0x438, 2) {
        let mut sb = [0u8; 256];
        if read_exact_at(&mut read_at, 0x400, &mut sb) >= 136 && sb[0x38] == 0x53 && sb[0x39] == 0xef {
            let log_bsize = u32::from_le_bytes([sb[0x18], sb[0x19], sb[0x1a], sb[0x1b]]);
            let bsize = if log_bsize <= 6 { 1024u64 << log_bsize } else { 4096 };
            let feat_compat = u32::from_le_bytes([sb[0x5c], sb[0x5d], sb[0x5e], sb[0x5f]]);
            let feat_incompat = u32::from_le_bytes([sb[0x60], sb[0x61], sb[0x62], sb[0x63]]);
            let feat_ro = u32::from_le_bytes([sb[0x64], sb[0x65], sb[0x66], sb[0x67]]);
            let fs_type = if (feat_incompat & !0x0012) != 0 || (feat_ro & !0x0007) != 0 {
                b"ext4".as_slice()
            } else if (feat_compat & 0x0004) != 0 {
                b"ext3".as_slice()
            } else {
                b"ext2".as_slice()
            };
            let mut u = [0u8; 16];
            u.copy_from_slice(&sb[0x68..0x78]);
            out.push(SuperblockSig {
                usage: b"filesystem",
                fs_type,
                magic_offset: 0x438,
                magic_bytes: sb[0x38..0x3a].to_vec(),
                label: trim_cstr(&sb[0x78..0x88]),
                uuid: format_uuid_bytes(&u),
                version: b"1.0".to_vec(),
                sec_type: Vec::new(),
                block_size: bsize,
            });
        }
    }

    // Minix at 0x410
    if size >= 1536 && !is_hidden(hidden, 0x410, 2) {
        let mut mag = [0u8; 2];
        if read_exact_at(&mut read_at, 0x410, &mut mag) == 2 {
            let m = u16::from_le_bytes(mag);
            if matches!(m, 0x137f | 0x138f | 0x2468 | 0x2478 | 0x4d5a) {
                let ver = match m {
                    0x137f | 0x138f => b"1".to_vec(),
                    0x2468 | 0x2478 => b"2".to_vec(),
                    _ => b"3".to_vec(),
                };
                out.push(SuperblockSig {
                    usage: b"filesystem",
                    fs_type: b"minix",
                    magic_offset: 0x410,
                    magic_bytes: mag.to_vec(),
                    label: Vec::new(),
                    uuid: Vec::new(),
                    version: ver,
                    sec_type: Vec::new(),
                    block_size: 1024,
                });
            }
        }
    }

    // Squashfs at 0
    {
        let mut mag = [0u8; 4];
        if read_exact_at(&mut read_at, 0, &mut mag) == 4 && &mag == b"hsqs" && !is_hidden(hidden, 0, 4) {
            out.push(SuperblockSig {
                usage: b"filesystem",
                fs_type: b"squashfs",
                magic_offset: 0,
                magic_bytes: mag.to_vec(),
                label: Vec::new(),
                uuid: Vec::new(),
                version: b"4.0".to_vec(),
                sec_type: Vec::new(),
                block_size: 4096,
            });
        }
    }

    // Cramfs at 0 or 512
    for off in [0u64, 512] {
        if size >= off + 64 && !is_hidden(hidden, off, 4) {
            let mut sb = [0u8; 64];
            if read_exact_at(&mut read_at, off, &mut sb) == 64 && sb[0..4] == [0x45, 0x3d, 0xcd, 0x28] {
                out.push(SuperblockSig {
                    usage: b"filesystem",
                    fs_type: b"cramfs",
                    magic_offset: off,
                    magic_bytes: sb[0..4].to_vec(),
                    label: trim_cstr(&sb[48..64]),
                    uuid: Vec::new(),
                    version: Vec::new(),
                    sec_type: Vec::new(),
                    block_size: 4096,
                });
                break;
            }
        }
    }

    // ISO9660 at 0x8001
    if size >= 0x8800 && !is_hidden(hidden, 0x8001, 5) {
        let mut pvd = [0u8; 128];
        if read_exact_at(&mut read_at, 0x8000, &mut pvd) == 128 && pvd[0] == 1 && &pvd[1..6] == b"CD001" {
            out.push(SuperblockSig {
                usage: b"filesystem",
                fs_type: b"iso9660",
                magic_offset: 0x8001,
                magic_bytes: b"CD001".to_vec(),
                label: trim_ascii_right_spaces(&pvd[40..72]),
                uuid: Vec::new(),
                version: Vec::new(),
                sec_type: Vec::new(),
                block_size: 2048,
            });
        }
    }

    // VFAT / FAT
    {
        let mut sec = [0u8; 512];
        if read_exact_at(&mut read_at, 0, &mut sec) == 512 && sec[510] == 0x55 && sec[511] == 0xaa {
            let bps = u16::from_le_bytes([sec[11], sec[12]]);
            let spc = sec[13];
            let has_fat32_sig = &sec[0x52..0x5a] == b"FAT32   ";
            let has_fat16_sig = &sec[0x36..0x3b] == b"FAT12"
                || &sec[0x36..0x3b] == b"FAT16"
                || &sec[0x36..0x3b] == b"FAT  ";
            if bps >= 512 && bps.is_power_of_two() && spc.is_power_of_two() && (has_fat32_sig || has_fat16_sig) {
                let (mag_off, mag_len, vol_id, label_slice) = if has_fat32_sig {
                    (0x52u64, 8usize, &sec[0x43..0x47], &sec[0x47..0x52])
                } else {
                    (0x36u64, 5usize, &sec[0x27..0x2b], &sec[0x2b..0x36])
                };
                if !is_hidden(hidden, mag_off, mag_len as u64) {
                    let serial = format!(
                        "{:02X}{:02X}-{:02X}{:02X}",
                        vol_id[3], vol_id[2], vol_id[1], vol_id[0]
                    )
                    .into_bytes();
                    let label = trim_ascii_right_spaces(label_slice);
                    let clean_label = if label == b"NO NAME" { Vec::new() } else { label };
                    out.push(SuperblockSig {
                        usage: b"filesystem",
                        fs_type: b"vfat",
                        magic_offset: mag_off,
                        magic_bytes: sec[mag_off as usize..mag_off as usize + mag_len].to_vec(),
                        label: clean_label,
                        uuid: serial,
                        version: if has_fat32_sig { b"FAT32".to_vec() } else { b"FAT16".to_vec() },
                        sec_type: b"msdos".to_vec(),
                        block_size: u64::from(bps),
                    });
                }
            }
        }
    }

    // bcache & bcachefs superblocks
    {
        const BCACHE_MAGIC: [u8; 16] = [
            0xc6, 0x85, 0x73, 0xf6, 0x4e, 0x1a, 0x45, 0xca,
            0x82, 0x65, 0xf5, 0x7f, 0x48, 0xba, 0x6d, 0x81,
        ];
        const BCACHEFS_MAGIC: [u8; 16] = [
            0xc6, 0x85, 0x73, 0xf6, 0x66, 0xce, 0x90, 0xa9,
            0xd9, 0x6a, 0x60, 0xcf, 0x80, 0x3d, 0xf7, 0xef,
        ];
        let mut sb_offs = Vec::new();
        sb_offs.push(0x1000u64);
        if size >= 0x200000 + 256 {
            sb_offs.push(0x200000u64);
        }
        if size >= 0x100000 + 0x1000 {
            let tail_off = size - 0x100000;
            if !sb_offs.contains(&tail_off) {
                sb_offs.push(tail_off);
            }
        }
        for sb_off in sb_offs {
            let mut sb = [0u8; 128];
            if read_exact_at(&mut read_at, sb_off, &mut sb) < 128 {
                continue;
            }
            let magic = &sb[0x18..0x28];
            let mag_off = sb_off + 0x18;
            if magic == BCACHEFS_MAGIC || (sb_off == 0x1000 && magic == BCACHE_MAGIC && size >= 131_072) {
                let offset_sectors = u64::from_le_bytes([
                    sb[0x68], sb[0x69], sb[0x6a], sb[0x6b], sb[0x6c], sb[0x6d], sb[0x6e], sb[0x6f],
                ]);
                let nr_devices = sb[0x7b];
                let dev_idx = sb[0x7a];
                if magic == BCACHEFS_MAGIC
                    && offset_sectors == sb_off / 512
                    && nr_devices != 0
                    && dev_idx < nr_devices
                    && !is_hidden(hidden, mag_off, 16)
                {
                    let mut u = [0u8; 16];
                    u.copy_from_slice(&sb[0x38..0x48]);
                    let ver = u16::from_le_bytes([sb[0x10], sb[0x11]]);
                    let bsz = u64::from(u16::from_le_bytes([sb[0x78], sb[0x79]])) * 512;
                    out.push(SuperblockSig {
                        usage: b"filesystem",
                        fs_type: b"bcachefs",
                        magic_offset: mag_off,
                        magic_bytes: magic.to_vec(),
                        label: trim_cstr(&sb[0x48..0x68]),
                        uuid: format_uuid_bytes(&u),
                        version: format!("{}.{}", ver >> 10, ver & 0x3ff).into_bytes(),
                        sec_type: Vec::new(),
                        block_size: bsz,
                    });
                    continue;
                }
            }
            if sb_off == 0x1000 && magic == BCACHE_MAGIC && size >= 8192 {
                let off_sec = u64::from_le_bytes([
                    sb[8], sb[9], sb[10], sb[11], sb[12], sb[13], sb[14], sb[15],
                ]);
                if off_sec == 8 && !is_hidden(hidden, mag_off, 16) {
                    let mut u = [0u8; 16];
                    u.copy_from_slice(&sb[0x28..0x38]);
                    out.push(SuperblockSig {
                        usage: b"other",
                        fs_type: b"bcache",
                        magic_offset: mag_off,
                        magic_bytes: magic.to_vec(),
                        label: trim_cstr(&sb[0x48..0x68]),
                        uuid: format_uuid_bytes(&u),
                        version: Vec::new(),
                        sec_type: Vec::new(),
                        block_size: 512,
                    });
                }
            }
        }
    }

    out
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
    let ssz = if sector_size >= 512 && sector_size.is_power_of_two() {
        sector_size
    } else {
        512
    };
    if size < ssz * 2 {
        return None;
    }

    let allow = |scheme: &[u8]| -> bool {
        match filter_type {
            None => true,
            Some(ft) => ft.eq_ignore_ascii_case(scheme),
        }
    };

    // Check GPT at LBA 1
    if allow(b"gpt") && !is_hidden(hidden, ssz, 8) {
        let mut hdr = [0u8; 512];
        if read_exact_at(&mut read_at, ssz, &mut hdr) >= 92 && &hdr[0..8] == b"EFI PART" {
            let mut dguid = [0u8; 16];
            dguid.copy_from_slice(&hdr[56..72]);
            let ent_lba = u64::from_le_bytes(hdr[72..80].try_into().unwrap_or([0; 8]));
            let num_ent = u32::from_le_bytes([hdr[80], hdr[81], hdr[82], hdr[83]]).min(256);
            let ent_sz = u32::from_le_bytes([hdr[84], hdr[85], hdr[86], hdr[87]]);
            let mut parts = Vec::new();
            if ent_sz >= 128 && ent_sz <= 512 {
                let mut ebuf = vec![0u8; ent_sz as usize];
                for i in 0..num_ent {
                    let off = ent_lba.saturating_mul(ssz).saturating_add(u64::from(i) * u64::from(ent_sz));
                    if off + u64::from(ent_sz) > size {
                        break;
                    }
                    if read_exact_at(&mut read_at, off, &mut ebuf) < 128 {
                        break;
                    }
                    let mut tguid = [0u8; 16];
                    tguid.copy_from_slice(&ebuf[0..16]);
                    if tguid == [0u8; 16] {
                        continue;
                    }
                    let mut pguid = [0u8; 16];
                    pguid.copy_from_slice(&ebuf[16..32]);
                    let first_lba = u64::from_le_bytes(ebuf[32..40].try_into().unwrap_or([0; 8]));
                    let last_lba = u64::from_le_bytes(ebuf[40..48].try_into().unwrap_or([0; 8]));
                    if last_lba < first_lba {
                        continue;
                    }
                    let attr = u64::from_le_bytes(ebuf[48..56].try_into().unwrap_or([0; 8]));
                    let mut pname = Vec::new();
                    for chunk in ebuf[56..128].chunks_exact(2) {
                        let ch = u16::from_le_bytes([chunk[0], chunk[1]]);
                        if ch == 0 {
                            break;
                        }
                        if ch < 0x80 {
                            pname.push(ch as u8);
                        } else {
                            let mut tmp = [0u8; 4];
                            if let Some(c) = char::from_u32(u32::from(ch)) {
                                pname.extend_from_slice(c.encode_utf8(&mut tmp).as_bytes());
                            }
                        }
                    }
                    parts.push(PartEntry {
                        nr: i + 1,
                        start_sec: first_lba,
                        nr_sectors: last_lba - first_lba + 1,
                        part_type: format_guid_le(&tguid),
                        name: pname,
                        uuid: format_guid_le(&pguid),
                        flags: format!("0x{attr:x}").into_bytes(),
                    });
                }
            }
            return Some(PartTable {
                scheme: b"gpt",
                magic_offset: ssz,
                magic_bytes: b"EFI PART".to_vec(),
                pt_uuid: format_guid_le(&dguid),
                parts,
            });
        }
    }

    // Check MBR/DOS at offset 0 (magic 0x55aa at 510)
    if allow(b"dos") && !is_hidden(hidden, 510, 2) {
        let mut mbr = [0u8; 512];
        if read_exact_at(&mut read_at, 0, &mut mbr) == 512 && mbr[510] == 0x55 && mbr[511] == 0xaa {
            let disk_id = u32::from_le_bytes([mbr[440], mbr[441], mbr[442], mbr[443]]);
            let mut parts = Vec::new();
            let mut saw_nonzero = false;
            let mut ext_base = 0u64;
            for idx in 0..4u32 {
                let off = 446 + (idx as usize) * 16;
                let boot = mbr[off];
                let ptype = mbr[off + 4];
                let start = u32::from_le_bytes([mbr[off + 8], mbr[off + 9], mbr[off + 10], mbr[off + 11]]);
                let count = u32::from_le_bytes([mbr[off + 12], mbr[off + 13], mbr[off + 14], mbr[off + 15]]);
                if ptype == 0 || count == 0 {
                    continue;
                }
                saw_nonzero = true;
                if matches!(ptype, 0x05 | 0x0f | 0x85) && ext_base == 0 {
                    ext_base = u64::from(start);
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

            if ext_base != 0 {
                let mut cur_ebr = ext_base;
                let mut lnr = 5u32;
                let mut ebr = [0u8; 512];
                for _ in 0..64 {
                    let byte_off = cur_ebr.saturating_mul(ssz);
                    if byte_off + 512 > size || read_exact_at(&mut read_at, byte_off, &mut ebr) < 512 {
                        break;
                    }
                    if ebr[510] != 0x55 || ebr[511] != 0xaa {
                        break;
                    }
                    let e1_type = ebr[450];
                    let e1_start = u32::from_le_bytes([ebr[454], ebr[455], ebr[456], ebr[457]]);
                    let e1_cnt = u32::from_le_bytes([ebr[458], ebr[459], ebr[460], ebr[461]]);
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
                    let e2_start = u32::from_le_bytes([ebr[470], ebr[471], ebr[472], ebr[473]]);
                    if e2_type == 0 || e2_start == 0 {
                        break;
                    }
                    let next_ebr = ext_base.saturating_add(u64::from(e2_start));
                    if next_ebr <= cur_ebr {
                        break;
                    }
                    cur_ebr = next_ebr;
                }
            }

            if saw_nonzero || disk_id != 0 {
                return Some(PartTable {
                    scheme: b"dos",
                    magic_offset: 510,
                    magic_bytes: vec![0x55, 0xaa],
                    pt_uuid: if disk_id != 0 {
                        format!("{disk_id:08x}").into_bytes()
                    } else {
                        Vec::new()
                    },
                    parts,
                });
            }
        }
    }

    None
}
