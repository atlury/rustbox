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

    // Check GPT at LBA 1, falling back to backup GPT header at last LBA
    if allow(b"gpt") {
        let mut hdr = [0u8; 512];
        let mut gpt_off = None;
        if !is_hidden(hidden, ssz, 8)
            && read_exact_at(&mut read_at, ssz, &mut hdr) >= 92
            && &hdr[0..8] == b"EFI PART"
        {
            gpt_off = Some(ssz);
        } else if size >= ssz * 34 {
            let bak_off = (size / ssz).saturating_sub(1).saturating_mul(ssz);
            if bak_off > ssz
                && !is_hidden(hidden, bak_off, 8)
                && read_exact_at(&mut read_at, bak_off, &mut hdr) >= 92
                && &hdr[0..8] == b"EFI PART"
            {
                gpt_off = Some(bak_off);
            }
        }
        if let Some(magic_off) = gpt_off {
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
                magic_offset: magic_off,
                magic_bytes: b"EFI PART".to_vec(),
                pt_uuid: format_guid_le(&dguid),
                parts,
            });
        }
    }

    let probe_bsd_at = |read_at: &mut F, base_off: u64, parent_info: Option<(u8, u64, u64)>, next_nr: &mut u32| -> Option<(u64, Vec<PartEntry>)> {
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
            let mag1 = u32::from_le_bytes([lbuf[0], lbuf[1], lbuf[2], lbuf[3]]);
            let mag2 = u32::from_le_bytes([lbuf[132], lbuf[133], lbuf[134], lbuf[135]]);
            if mag1 != 0x8256_4557 || mag2 != 0x8256_4557 {
                continue;
            }
            let mut xsum = 0u16;
            for ch in lbuf.chunks_exact(2) {
                xsum ^= u16::from_le_bytes([ch[0], ch[1]]);
            }
            if xsum != 0 {
                continue;
            }
            let nparts = usize::from(u16::from_le_bytes([lbuf[138], lbuf[139]])).min(16);
            let mut out = Vec::new();
            let freebsd_rel = if let Some((ptype, parent_start, _)) = parent_info {
                if ptype == 0xa5 && nparts >= 3 {
                    let c_off = 148 + 2 * 16;
                    let p2_offset = u32::from_le_bytes([lbuf[c_off + 4], lbuf[c_off + 5], lbuf[c_off + 6], lbuf[c_off + 7]]);
                    if p2_offset == 0 { parent_start } else { 0 }
                } else {
                    0
                }
            } else {
                0
            };
            for i in 0..nparts {
                let po = 148 + i * 16;
                let p_size = u32::from_le_bytes([lbuf[po], lbuf[po + 1], lbuf[po + 2], lbuf[po + 3]]);
                let p_offset = u32::from_le_bytes([lbuf[po + 4], lbuf[po + 5], lbuf[po + 6], lbuf[po + 7]]);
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
        if read_exact_at(&mut read_at, 0, &mut mbr) == 512 && mbr[510] == 0x55 && mbr[511] == 0xaa {
            let disk_id = u32::from_le_bytes([mbr[440], mbr[441], mbr[442], mbr[443]]);
            let mut parts = Vec::new();
            let mut saw_nonzero = false;
            let mut ext_base = 0u64;
            let mut bsd_parents: Vec<(u8, u64, u64)> = Vec::new();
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
                if matches!(ptype, 0xa5 | 0xa6 | 0xa9) {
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
                    if next_ebr < ext_base || visited.contains(&next_ebr) {
                        break;
                    }
                    cur_ebr = next_ebr;
                }
            }

            if filter_type.is_none() {
                for (ptype, pstart, psize) in bsd_parents {
                    if let Some((_, nested)) = probe_bsd_at(
                        &mut read_at,
                        pstart.saturating_mul(ssz),
                        Some((ptype, pstart, psize)),
                        &mut lnr,
                    ) {
                        parts.extend(nested);
                    }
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

    // Standalone BSD disklabel
    if allow(b"bsd") {
        let mut next_nr = 1u32;
        if let Some((magic_off, parts)) = probe_bsd_at(&mut read_at, 0, None, &mut next_nr) {
            return Some(PartTable {
                scheme: b"bsd",
                magic_offset: magic_off,
                magic_bytes: vec![0x57, 0x45, 0x56, 0x82],
                pt_uuid: Vec::new(),
                parts,
            });
        }
    }

    // SGI disklabel at 0
    if allow(b"sgi") && !is_hidden(hidden, 0, 4) && size >= 512 {
        let mut sgi = [0u8; 512];
        if read_exact_at(&mut read_at, 0, &mut sgi) == 512 && sgi[0..4] == [0x0b, 0xe5, 0xa9, 0x41] {
            let mut sum = 0u32;
            for ch in sgi.chunks_exact(4) {
                sum = sum.wrapping_add(u32::from_be_bytes([ch[0], ch[1], ch[2], ch[3]]));
            }
            if sum == 0 {
                let mut parts = Vec::new();
                for i in 0..16usize {
                    let off = 312 + i * 12;
                    let num_blocks = u32::from_be_bytes([sgi[off], sgi[off + 1], sgi[off + 2], sgi[off + 3]]);
                    let first_block = u32::from_be_bytes([sgi[off + 4], sgi[off + 5], sgi[off + 6], sgi[off + 7]]);
                    let ptype = u32::from_be_bytes([sgi[off + 8], sgi[off + 9], sgi[off + 10], sgi[off + 11]]);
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
                return Some(PartTable {
                    scheme: b"sgi",
                    magic_offset: 0,
                    magic_bytes: vec![0x0b, 0xe5, 0xa9, 0x41],
                    pt_uuid: Vec::new(),
                    parts,
                });
            }
        }
    }

    // Sun disklabel at 0 (magic 0xDABE at 508)
    if allow(b"sun") && !is_hidden(hidden, 508, 2) && size >= 512 {
        let mut sun = [0u8; 512];
        if read_exact_at(&mut read_at, 0, &mut sun) == 512 && sun[508] == 0xda && sun[509] == 0xbe {
            let mut xsum = 0u16;
            for ch in sun.chunks_exact(2) {
                xsum ^= u16::from_be_bytes([ch[0], ch[1]]);
            }
            if xsum == 0 {
                let nhead = u64::from(u16::from_be_bytes([sun[436], sun[437]]));
                let nsect = u64::from(u16::from_be_bytes([sun[438], sun[439]]));
                let spc = nhead.saturating_mul(nsect);
                let vtoc_ver = u32::from_be_bytes([sun[128], sun[129], sun[130], sun[131]]);
                let vtoc_nparts = u16::from_be_bytes([sun[140], sun[141]]);
                let vtoc_sanity = u32::from_be_bytes([sun[188], sun[189], sun[190], sun[191]]);
                let valid_vtoc = vtoc_sanity == 0x600d_deee && vtoc_ver == 1 && vtoc_nparts <= 8;
                let nparts = if valid_vtoc { usize::from(vtoc_nparts) } else { 8 };
                let use_vtoc = valid_vtoc || (vtoc_sanity == 0 && vtoc_ver == 0 && vtoc_nparts == 0);
                let mut parts = Vec::new();
                for i in 0..nparts {
                    let poff = 444 + i * 8;
                    let start_cyl = u64::from(u32::from_be_bytes([sun[poff], sun[poff + 1], sun[poff + 2], sun[poff + 3]]));
                    let num_sec = u64::from(u32::from_be_bytes([sun[poff + 4], sun[poff + 5], sun[poff + 6], sun[poff + 7]]));
                    let (ptype, pflags) = if use_vtoc {
                        let ioff = 142 + i * 4;
                        (
                            u16::from_be_bytes([sun[ioff], sun[ioff + 1]]),
                            u16::from_be_bytes([sun[ioff + 2], sun[ioff + 3]]),
                        )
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
                return Some(PartTable {
                    scheme: b"sun",
                    magic_offset: 508,
                    magic_bytes: vec![0xda, 0xbe],
                    pt_uuid: Vec::new(),
                    parts,
                });
            }
        }
    }

    // Atari rootsector at 0 (512-byte sectors only)
    if allow(b"atari") && ssz == 512 && size / 512 <= i32::MAX as u64 {
        let mut rs = [0u8; 512];
        if read_exact_at(&mut read_at, 0, &mut rs) == 512 {
            let disk_sectors = size / 512;
            let rssize = u32::from_be_bytes([rs[0x1c2], rs[0x1c3], rs[0x1c4], rs[0x1c5]]);
            let is_linux_alnum = |b: u8| -> bool {
                b.is_ascii_alphanumeric()
                    || matches!(b, 0xc0..=0xd6 | 0xd8..=0xf6 | 0xf8..=0xff)
            };
            let is_valid_dim = |st: u32, sz: u32, maxoff: u32| -> bool {
                let end = u64::from(st) + u64::from(sz);
                st > 0 && st <= maxoff && sz > 0 && sz <= maxoff && end <= u64::from(maxoff)
            };
            let bsl_start = u32::from_be_bytes([rs[0x1f6], rs[0x1f7], rs[0x1f8], rs[0x1f9]]);
            let bsl_len = u32::from_be_bytes([rs[0x1fa], rs[0x1fb], rs[0x1fc], rs[0x1fd]]);
            let bsl_ok = (bsl_start == 0 && bsl_len == 0) || is_valid_dim(bsl_start, bsl_len, rssize);
            if rssize >= 2 && u64::from(rssize) <= disk_sectors && bsl_ok {
                let mut first_magic = None;
                for i in 0..4usize {
                    let off = 0x1c6 + i * 12;
                    let flags = rs[off];
                    let id = &rs[off + 1..off + 4];
                    let st = u32::from_be_bytes([rs[off + 4], rs[off + 5], rs[off + 6], rs[off + 7]]);
                    let sz = u32::from_be_bytes([rs[off + 8], rs[off + 9], rs[off + 10], rs[off + 11]]);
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
                        let st = u32::from_be_bytes([rs[off + 4], rs[off + 5], rs[off + 6], rs[off + 7]]);
                        let sz = u32::from_be_bytes([rs[off + 8], rs[off + 9], rs[off + 10], rs[off + 11]]);
                        if id == b"XGM" {
                            has_xgm = true;
                            let x0start = st;
                            let mut xstart = st;
                            let mut xrs = [0u8; 512];
                            for _ in 0..100 {
                                let xoff = u64::from(xstart) * 512;
                                if xoff + 512 > size || read_exact_at(&mut read_at, xoff, &mut xrs) < 512 {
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
                                let jst = u32::from_be_bytes([xrs[joff + 4], xrs[joff + 5], xrs[joff + 6], xrs[joff + 7]]);
                                let jsz = u32::from_be_bytes([xrs[joff + 8], xrs[joff + 9], xrs[joff + 10], xrs[joff + 11]]);
                                push_atari(&mut parts, &mut next_nr, xstart.wrapping_add(jst), jsz, jid, true);
                                let noff = 0x1c6 + (j + 1) * 12;
                                if (xrs[noff] & 1) == 0 || &xrs[noff + 1..noff + 4] != b"XGM" {
                                    break;
                                }
                                let nst = u32::from_be_bytes([xrs[noff + 4], xrs[noff + 5], xrs[noff + 6], xrs[noff + 7]]);
                                xstart = x0start.wrapping_add(nst);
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
                            let st = u32::from_be_bytes([rs[off + 4], rs[off + 5], rs[off + 6], rs[off + 7]]);
                            let sz = u32::from_be_bytes([rs[off + 8], rs[off + 9], rs[off + 10], rs[off + 11]]);
                            push_atari(&mut parts, &mut next_nr, st, sz, id, false);
                        }
                    }
                    return Some(PartTable {
                        scheme: b"atari",
                        magic_offset: magic_off,
                        magic_bytes,
                        pt_uuid: Vec::new(),
                        parts,
                    });
                }
            }
        }
    }

    None
}

const GPT_PART_TYPES: &[(&str, &str)] = &[
    ("C12A7328-F81F-11D2-BA4B-00A0C93EC93B", "EFI System"),
    ("024DEE41-33E7-11D3-9D69-0008C781F39F", "MBR partition scheme"),
    ("D3BFE2DE-3DAF-11DF-BA40-E3A556D89593", "Intel Fast Flash"),
    ("21686148-6449-6E6F-744E-656564454649", "BIOS boot"),
    ("F4019732-066E-4E12-8273-346C5641494F", "Sony boot partition"),
    ("BFBFAFE7-A34F-448A-9A5B-6213EB736C22", "Lenovo boot partition"),
    ("9E1A2D38-C612-4316-AA26-8B49521E5A8B", "PowerPC PReP boot"),
    ("7412F7D5-A156-4B13-81DC-867174929325", "ONIE boot"),
    ("D4E6E2CD-4469-46F3-B5CB-1BFF57AFC149", "ONIE config"),
    ("E3C9E316-0B5C-4DB8-817D-F92DF00215AE", "Microsoft reserved"),
    ("EBD0A0A2-B9E5-4433-87C0-68B6B72699C7", "Microsoft basic data"),
    ("5808C8AA-7E8F-42E0-85D2-E1E90434CFB3", "Microsoft LDM metadata"),
    ("AF9B60A0-1431-4F62-BC68-3311714A69AD", "Microsoft LDM data"),
    ("DE94BBA4-06D1-4D40-A16A-BFD50179D6AC", "Windows recovery environment"),
    ("37AFFC90-EF7D-4E96-91C3-2D7AE055B174", "IBM General Parallel Fs"),
    ("E75CAF8F-F680-4CEE-AFA3-B001E56EFC2D", "Microsoft Storage Spaces"),
    ("75894C1E-3AEB-11D3-B7C1-7B03A0000000", "HP-UX data"),
    ("E2A1E728-32E3-11D6-A682-7B03A0000000", "HP-UX service"),
    ("0657FD6D-A4AB-43C4-84E5-0933C84B4F4F", "Linux swap"),
    ("0FC63DAF-8483-4772-8E79-3D69D8477DE4", "Linux filesystem"),
    ("3B8F8425-20E0-4F3B-907F-1A25A76F98E8", "Linux server data"),
    ("44479540-F297-41B2-9AF7-D131D5F0458A", "Linux root (x86)"),
    ("4F68BCE3-E8CD-4DB1-96E7-FBCAF984B709", "Linux root (x86-64)"),
    ("6523F8AE-3EB1-4E2A-A05A-18B695AE656F", "Linux root (Alpha)"),
    ("D27F46ED-2919-4CB8-BD25-9531F3C16534", "Linux root (ARC)"),
    ("69DAD710-2CE4-4E3C-B16C-21A1D49ABED3", "Linux root (ARM)"),
    ("B921B045-1DF0-41C3-AF44-4C6F280D3FAE", "Linux root (ARM-64)"),
    ("993D8D3D-F80E-4225-855A-9DAF8ED7EA97", "Linux root (IA-64)"),
    ("77055800-792C-4F94-B39A-98C91B762BB6", "Linux root (LoongArch-64)"),
    ("37C58C8A-D913-4156-A25F-48B1B64E07F0", "Linux root (MIPS-32 LE)"),
    ("700BDA43-7A34-4507-B179-EEB93D7A7CA3", "Linux root (MIPS-64 LE)"),
    ("1AACDB3B-5444-4138-BD9E-E5C2239B2346", "Linux root (HPPA/PARISC)"),
    ("1DE3F1EF-FA98-47B5-8DCD-4A860A654D78", "Linux root (PPC)"),
    ("912ADE1D-A839-4913-8964-A10EEE08FBD2", "Linux root (PPC64)"),
    ("C31C45E6-3F39-412E-80FB-4809C4980599", "Linux root (PPC64LE)"),
    ("60D5A7FE-8E7D-435C-B714-3DD8162144E1", "Linux root (RISC-V-32)"),
    ("72EC70A6-CF74-40E6-BD49-4BDA08E8F224", "Linux root (RISC-V-64)"),
    ("08A7ACEA-624C-4A20-91E8-6E0FA67D23F9", "Linux root (S390)"),
    ("5EEAD9A9-FE09-4A1E-A1D7-520D00531306", "Linux root (S390X)"),
    ("C50CDD70-3862-4CC3-90E1-809A8C93EE2C", "Linux root (TILE-Gx)"),
    ("8DA63339-0007-60C0-C436-083AC8230908", "Linux reserved"),
    ("933AC7E1-2EB4-4F13-B844-0E14E2AEF915", "Linux home"),
    ("A19D880F-05FC-4D3B-A006-743F0F84911E", "Linux RAID"),
    ("E6D6D379-F507-44C2-A23C-238F2A3DF928", "Linux LVM"),
    ("4D21B016-B534-45C2-A9FB-5C16E091FD2D", "Linux variable data"),
    ("7EC6F557-3BC5-4ACA-B293-16EF5DF639D1", "Linux temporary data"),
    ("75250D76-8CC6-458E-BD66-BD47CC81A812", "Linux /usr (x86)"),
    ("8484680C-9521-48C6-9C11-B0720656F69E", "Linux /usr (x86-64)"),
    ("E18CF08C-33EC-4C0D-8246-C6C6FB3DA024", "Linux /usr (Alpha)"),
    ("7978A683-6316-4922-BBEE-38BFF5A2FECC", "Linux /usr (ARC)"),
    ("7D0359A3-02B3-4F0A-865C-654403E70625", "Linux /usr (ARM)"),
    ("B0E01050-EE5F-4390-949A-9101B17104E9", "Linux /usr (ARM-64)"),
    ("4301D2A6-4E3B-4B2A-BB94-9E0B2C4225EA", "Linux /usr (IA-64)"),
    ("E611C702-575C-4CBE-9A46-434FA0BF7E3F", "Linux /usr (LoongArch-64)"),
    ("0F4868E9-9952-4706-979F-3ED3A473E947", "Linux /usr (MIPS-32 LE)"),
    ("C97C1F32-BA06-40B4-9F22-236061B08AA8", "Linux /usr (MIPS-64 LE)"),
    ("DC4A4480-6917-4262-A4EC-DB9384949F25", "Linux /usr (HPPA/PARISC)"),
    ("7D14FEC5-CC71-415D-9D6C-06BF0B3C3EAF", "Linux /usr (PPC)"),
    ("2C9739E2-F068-46B3-9FD0-01C5A9AFBCCA", "Linux /usr (PPC64)"),
    ("15BB03AF-77E7-4D4A-B12B-C0D084F7491C", "Linux /usr (PPC64LE)"),
    ("B933FB22-5C3F-4F91-AF90-E2BB0FA50702", "Linux /usr (RISC-V-32)"),
    ("BEAEC34B-8442-439B-A40B-984381ED097D", "Linux /usr (RISC-V-64)"),
    ("CD0F869B-D0FB-4CA0-B141-9EA87CC78D66", "Linux /usr (S390)"),
    ("8A4F5770-50AA-4ED3-874A-99B710DB6FEA", "Linux /usr (S390X)"),
    ("55497029-C7C1-44CC-AA39-815ED1558630", "Linux /usr (TILE-Gx)"),
    ("D13C5D3B-B5D1-422A-B29F-9454FDC89D76", "Linux root verity (x86)"),
    ("2C7357ED-EBD2-46D9-AEC1-23D437EC2BF5", "Linux root verity (x86-64)"),
    ("FC56D9E9-E6E5-4C06-BE32-E74407CE09A5", "Linux root verity (Alpha)"),
    ("24B2D975-0F97-4521-AFA1-CD531E421B8D", "Linux root verity (ARC)"),
    ("7386CDF2-203C-47A9-A498-F2ECCE45A2D6", "Linux root verity (ARM)"),
    ("DF3300CE-D69F-4C92-978C-9BFB0F38D820", "Linux root verity (ARM-64)"),
    ("86ED10D5-B607-45BB-8957-D350F23D0571", "Linux root verity (IA-64)"),
    ("F3393B22-E9AF-4613-A948-9D3BFBD0C535", "Linux root verity (LoongArch-64)"),
    ("D7D150D2-2A04-4A33-8F12-16651205FF7B", "Linux root verity (MIPS-32 LE)"),
    ("16B417F8-3E06-4F57-8DD2-9B5232F41AA6", "Linux root verity (MIPS-64 LE)"),
    ("D212A430-FBC5-49F9-A983-A7FEEF2B8D0E", "Linux root verity (HPPA/PARISC)"),
    ("98CFE649-1588-46DC-B2F0-ADD147424925", "Linux root verity (PPC)"),
    ("9225A9A3-3C19-4D89-B4F6-EEFF88F17631", "Linux root verity (PPC64)"),
    ("906BD944-4589-4AAE-A4E4-DD983917446A", "Linux root verity (PPC64LE)"),
    ("AE0253BE-1167-4007-AC68-43926C14C5DE", "Linux root verity (RISC-V-32)"),
    ("B6ED5582-440B-4209-B8DA-5FF7C419EA3D", "Linux root verity (RISC-V-64)"),
    ("7AC63B47-B25C-463B-8DF8-B4A94E6C90E1", "Linux root verity (S390)"),
    ("B325BFBE-C7BE-4AB8-8357-139E652D2F6B", "Linux root verity (S390X)"),
    ("966061EC-28E4-4B2E-B4A5-1F0A825A1D84", "Linux root verity (TILE-Gx)"),
    ("8F461B0D-14EE-4E81-9AA9-049B6FB97ABD", "Linux /usr verity (x86)"),
    ("77FF5F63-E7B6-4633-ACF4-1565B864C0E6", "Linux /usr verity (x86-64)"),
    ("8CCE0D25-C0D0-4A44-BD87-46331BF1DF67", "Linux /usr verity (Alpha)"),
    ("FCA0598C-D880-4591-8C16-4EDA05C7347C", "Linux /usr verity (ARC)"),
    ("C215D751-7BCD-4649-BE90-6627490A4C05", "Linux /usr verity (ARM)"),
    ("6E11A4E7-FBCA-4DED-B9E9-E1A512BB664E", "Linux /usr verity (ARM-64)"),
    ("6A491E03-3BE7-4545-8E38-83320E0EA880", "Linux /usr verity (IA-64)"),
    ("F46B2C26-59AE-48F0-9106-C50ED47F673D", "Linux /usr verity (LoongArch-64)"),
    ("46B98D8D-B55C-4E8F-AAB3-37FCA7F80752", "Linux /usr verity (MIPS-32 LE)"),
    ("3C3D61FE-B5F3-414D-BB71-8739A694A4EF", "Linux /usr verity (MIPS-64 LE)"),
    ("5843D618-EC37-48D7-9F12-CEA8E08768B2", "Linux /usr verity (HPPA/PARISC)"),
    ("DF765D00-270E-49E5-BC75-F47BB2118B09", "Linux /usr verity (PPC)"),
    ("BDB528A5-A259-475F-A87D-DA53FA736A07", "Linux /usr verity (PPC64)"),
    ("EE2B9983-21E8-4153-86D9-B6901A54D1CE", "Linux /usr verity (PPC64LE)"),
    ("CB1EE4E3-8CD0-4136-A0A4-AA61A32E8730", "Linux /usr verity (RISC-V-32)"),
    ("8F1056BE-9B05-47C4-81D6-BE53128E5B54", "Linux /usr verity (RISC-V-64)"),
    ("B663C618-E7BC-4D6D-90AA-11B756BB1797", "Linux /usr verity (S390)"),
    ("31741CC4-1A2A-4111-A581-E00B447D2D06", "Linux /usr verity (S390X)"),
    ("2FB4BF56-07FA-42DA-8132-6B139F2026AE", "Linux /usr verity (TILE-Gx)"),
    ("BC13C2FF-59E6-4262-A352-B275FD6F7172", "Linux extended boot"),
    ("773F91EF-66D4-49B5-BD83-D683BF40AD16", "Linux user's home"),
    ("516E7CB4-6ECF-11D6-8FF8-00022D09712B", "FreeBSD data"),
    ("83BD6B9D-7F41-11DC-BE0B-001560B84F0F", "FreeBSD boot"),
    ("516E7CB5-6ECF-11D6-8FF8-00022D09712B", "FreeBSD swap"),
    ("516E7CB6-6ECF-11D6-8FF8-00022D09712B", "FreeBSD UFS"),
    ("516E7CBA-6ECF-11D6-8FF8-00022D09712B", "FreeBSD ZFS"),
    ("516E7CB8-6ECF-11D6-8FF8-00022D09712B", "FreeBSD Vinum"),
    ("48465300-0000-11AA-AA11-00306543ECAC", "Apple HFS/HFS+"),
    ("7C3457EF-0000-11AA-AA11-00306543ECAC", "Apple APFS"),
    ("55465300-0000-11AA-AA11-00306543ECAC", "Apple UFS"),
    ("52414944-0000-11AA-AA11-00306543ECAC", "Apple RAID"),
    ("52414944-5F4F-11AA-AA11-00306543ECAC", "Apple RAID offline"),
    ("426F6F74-0000-11AA-AA11-00306543ECAC", "Apple boot"),
    ("4C616265-6C00-11AA-AA11-00306543ECAC", "Apple label"),
    ("5265636F-7665-11AA-AA11-00306543ECAC", "Apple TV recovery"),
    ("53746F72-6167-11AA-AA11-00306543ECAC", "Apple Core storage"),
    ("69646961-6700-11AA-AA11-00306543ECAC", "Apple Silicon boot"),
    ("52637672-7900-11AA-AA11-00306543ECAC", "Apple Silicon recovery"),
    ("6A82CB45-1DD2-11B2-99A6-080020736631", "Solaris boot"),
    ("6A85CF4D-1DD2-11B2-99A6-080020736631", "Solaris root"),
    ("6A898CC3-1DD2-11B2-99A6-080020736631", "ZFS pool member"),
    ("6A87C46F-1DD2-11B2-99A6-080020736631", "Solaris swap"),
    ("6A8B642B-1DD2-11B2-99A6-080020736631", "Solaris backup"),
    ("6A8EF2E9-1DD2-11B2-99A6-080020736631", "Solaris /var"),
    ("6A90BA39-1DD2-11B2-99A6-080020736631", "Solaris /home"),
    ("6A9283A5-1DD2-11B2-99A6-080020736631", "Solaris alternate sector"),
    ("6A945A3B-1DD2-11B2-99A6-080020736631", "Solaris reserved 1"),
    ("6A9630D1-1DD2-11B2-99A6-080020736631", "Solaris reserved 2"),
    ("6A980767-1DD2-11B2-99A6-080020736631", "Solaris reserved 3"),
    ("6A96237F-1DD2-11B2-99A6-080020736631", "Solaris reserved 4"),
    ("6A8D2AC7-1DD2-11B2-99A6-080020736631", "Solaris reserved 5"),
    ("49F48D32-B10E-11DC-B99B-0019D1879648", "NetBSD swap"),
    ("49F48D5A-B10E-11DC-B99B-0019D1879648", "NetBSD FFS"),
    ("49F48D82-B10E-11DC-B99B-0019D1879648", "NetBSD LFS"),
    ("2DB519C4-B10F-11DC-B99B-0019D1879648", "NetBSD concatenated"),
    ("2DB519EC-B10F-11DC-B99B-0019D1879648", "NetBSD encrypted"),
    ("49F48DAA-B10E-11DC-B99B-0019D1879648", "NetBSD RAID"),
    ("FE3A2A5D-4F32-41A7-B725-ACCC3285A309", "ChromeOS kernel"),
    ("3CB8E202-3B7E-47DD-8A3C-7FF2A13CFCEC", "ChromeOS root fs"),
    ("2E0A753D-9E48-43B0-8337-B15192CB1B5E", "ChromeOS reserved"),
    ("CAB6E88E-ABF3-4102-A07A-D4BB9BE3C1D3", "ChromeOS firmware"),
    ("09845860-705F-4BB5-B16C-8A8A099CAF52", "ChromeOS miniOS"),
    ("3F0F8318-F146-4E6B-8222-C28C8F02E0D5", "ChromeOS hibernate"),
    ("85D5E45A-237C-11E1-B4B3-E89A8F7FC3A7", "MidnightBSD data"),
    ("85D5E45E-237C-11E1-B4B3-E89A8F7FC3A7", "MidnightBSD boot"),
    ("85D5E45B-237C-11E1-B4B3-E89A8F7FC3A7", "MidnightBSD swap"),
    ("0394EF8B-237E-11E1-B4B3-E89A8F7FC3A7", "MidnightBSD UFS"),
    ("85D5E45D-237C-11E1-B4B3-E89A8F7FC3A7", "MidnightBSD ZFS"),
    ("85D5E45C-237C-11E1-B4B3-E89A8F7FC3A7", "MidnightBSD Vinum"),
    ("45B0969E-9B03-4F30-B4C6-B4B80CEFF106", "Ceph Journal"),
    ("45B0969E-9B03-4F30-B4C6-5EC00CEFF106", "Ceph Encrypted Journal"),
    ("4FBD7E29-9D25-41B8-AFD0-062C0CEFF05D", "Ceph OSD"),
    ("4FBD7E29-9D25-41B8-AFD0-5EC00CEFF05D", "Ceph crypt OSD"),
    ("89C57F98-2FE5-4DC0-89C1-F3AD0CEFF2BE", "Ceph disk in creation"),
    ("89C57F98-2FE5-4DC0-89C1-5EC00CEFF2BE", "Ceph crypt disk in creation"),
    ("AA31E02A-400F-11DB-9590-000C2911D1B8", "VMware VMFS"),
    ("9D275380-40AD-11DB-BF97-000C2911D1B8", "VMware Diagnostic"),
    ("381CFCCC-7288-11E0-92EE-000C2911D0B2", "VMware Virtual SAN"),
    ("77719A0C-A4A0-11E3-A47E-000C29745A24", "VMware Virsto"),
    ("9198EFFC-31C0-11DB-8F78-000C2911D1B8", "VMware Reserved"),
    ("824CC7A0-36A8-11E3-890A-952519AD3F61", "OpenBSD data"),
    ("CEF5A9AD-73BC-4601-89F3-CDEEEEE321A1", "QNX6 file system"),
    ("C91818F9-8025-47AF-89D2-F030D7000C2C", "Plan 9 partition"),
    ("5B193300-FC78-40CD-8002-E86C45580B47", "HiFive FSBL"),
    ("2E54B353-1271-4842-806F-E436D6AF6985", "HiFive BBL"),
    ("42465331-3BA3-10F1-802A-4861696B7521", "Haiku BFS"),
    ("6828311A-BA55-42A4-BCDE-A89BB5EDECAE", "Marvell Armada 3700 Boot partition"),
    ("9D087404-1CA5-11DC-8817-01301BB8A9F5", "DragonFlyBSD Label32"),
    ("9D58FDBD-1CA5-11DC-8817-01301BB8A9F5", "DragonFlyBSD Swap"),
    ("9D94CE7C-1CA5-11DC-8817-01301BB8A9F5", "DragonFlyBSD UFS1"),
    ("9DD4478F-1CA5-11DC-8817-01301BB8A9F5", "DragonFlyBSD Vinum"),
    ("DBD5211B-1CA5-11DC-8817-01301BB8A9F5", "DragonFlyBSD CCD"),
    ("3D48CE54-1D16-11DC-8696-01301BB8A9F5", "DragonFlyBSD Label64"),
    ("BD215AB2-1D16-11DC-8696-01301BB8A9F5", "DragonFlyBSD Legacy"),
    ("61DC63AC-6E38-11DC-8513-01301BB8A9F5", "DragonFlyBSD HAMMER"),
    ("5CBB9AD1-862D-11DC-A94D-01301BB8A9F5", "DragonFlyBSD HAMMER2"),
    ("3DE21764-95BD-54BD-A5C3-4ABE786F38A8", "U-Boot environment"),
    ("734E5AFE-F61A-11E6-BC64-92361F002671", "Atari TOS basic data"),
    ("35540011-B055-499F-842D-C69AECA357B7", "Atari TOS raw data (XHDI)"),
    ("481B2A38-0561-420B-B72A-F1C4988EFC16", "Minix filesystem"),
];

pub fn gpt_part_type_guid_by_seq(seq: usize) -> Option<[u8; 16]> {
    let idx = seq.checked_sub(1)?;
    let (guid, _) = GPT_PART_TYPES.get(idx)?;
    parse_gpt_guid(guid.as_bytes())
}

pub fn gpt_part_type_name(guid: &[u8]) -> &[u8] {
    if let Ok(s) = core::str::from_utf8(guid) {
        let up = s.to_ascii_uppercase();
        for &(g, name) in GPT_PART_TYPES {
            if g == up {
                return name.as_bytes();
            }
        }
    }
    guid
}

pub fn parse_gpt_guid(text: &[u8]) -> Option<[u8; 16]> {
    let hex: Vec<u8> = text.iter().copied().filter(|&b| b != b'-').collect();
    if hex.len() != 32 {
        return None;
    }
    let mut raw = [0u8; 16];
    for (i, ch) in hex.chunks_exact(2).enumerate() {
        let hi = (ch[0] as char).to_digit(16)? as u8;
        let lo = (ch[1] as char).to_digit(16)? as u8;
        raw[i] = (hi << 4) | lo;
    }
    Some([
        raw[3], raw[2], raw[1], raw[0], raw[5], raw[4], raw[7], raw[6],
        raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
    ])
}

pub fn format_gpt_guid_upper(u: &[u8; 16]) -> Vec<u8> {
    format!(
        "{:02X}{:02X}{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        u[3], u[2], u[1], u[0], u[5], u[4], u[7], u[6],
        u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]
    )
    .into_bytes()
}

pub fn resolve_gpt_part_type_guid(spec: &[u8]) -> Option<[u8; 16]> {
    let s = core::str::from_utf8(spec).ok()?.trim();
    if s.eq_ignore_ascii_case("L") || s.eq_ignore_ascii_case("linux") {
        return parse_gpt_guid(b"0FC63DAF-8483-4772-8E79-3D69D8477DE4");
    }
    if s.eq_ignore_ascii_case("S") || s.eq_ignore_ascii_case("swap") {
        return parse_gpt_guid(b"0657FD6D-A4AB-43C4-84E5-0933C84B4F4F");
    }
    if s.eq_ignore_ascii_case("H") || s.eq_ignore_ascii_case("home") {
        return parse_gpt_guid(b"933AC7E1-2EB4-4F13-B844-0E14E2AEF915");
    }
    if s.eq_ignore_ascii_case("U") || s.eq_ignore_ascii_case("uefi") {
        return parse_gpt_guid(b"C12A7328-F81F-11D2-BA4B-00A0C93EC93B");
    }
    if s.eq_ignore_ascii_case("R") || s.eq_ignore_ascii_case("raid") {
        return parse_gpt_guid(b"A19D880F-05FC-4D3B-A006-743F0F84911E");
    }
    if s.eq_ignore_ascii_case("V") || s.eq_ignore_ascii_case("lvm") {
        return parse_gpt_guid(b"E6D6D379-F507-44C2-A23C-238F2A3DF928");
    }
    if s.eq_ignore_ascii_case("X") || s.eq_ignore_ascii_case("xbootldr") {
        return parse_gpt_guid(b"BC13C2FF-59E6-4262-A352-B275FD6F7172");
    }
    parse_gpt_guid(s.as_bytes())
}
