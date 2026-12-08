// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::blkid_probe::{
    PartEntry, PartTable, format_gpt_guid_upper, gpt_part_type_name, parse_gpt_guid,
    probe_partition_table, probe_superblocks, resolve_gpt_part_type_guid,
};
use rustbox_core::diag::{format_error, short_program_name};
use rustbox_core::digest::crc32b_ieee;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    format_ul_version, mbr_part_bootable, parse_ul_size_or_err, ul_size_to_human,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const SPECS: [OptSpec<'static>; 44] = [
    OptSpec { long: "activate", short: Some(b'A'), arg_kind: OptArgKind::None, val: b'A' as i32 },
    OptSpec { long: "append", short: Some(b'a'), arg_kind: OptArgKind::None, val: b'a' as i32 },
    OptSpec { long: "backup", short: Some(b'b'), arg_kind: OptArgKind::None, val: b'b' as i32 },
    OptSpec { long: "backup-pt-sectors", short: Some(b'B'), arg_kind: OptArgKind::None, val: b'B' as i32 },
    OptSpec { long: "dump", short: Some(b'd'), arg_kind: OptArgKind::None, val: b'd' as i32 },
    OptSpec { long: "list-free", short: Some(b'F'), arg_kind: OptArgKind::None, val: b'F' as i32 },
    OptSpec { long: "force", short: Some(b'f'), arg_kind: OptArgKind::None, val: b'f' as i32 },
    OptSpec { long: "show-pt-geometry", short: Some(b'G'), arg_kind: OptArgKind::None, val: b'G' as i32 },
    OptSpec { long: "show-geometry", short: Some(b'g'), arg_kind: OptArgKind::None, val: b'g' as i32 },
    OptSpec { long: "json", short: Some(b'J'), arg_kind: OptArgKind::None, val: b'J' as i32 },
    OptSpec { long: "list", short: Some(b'l'), arg_kind: OptArgKind::None, val: b'l' as i32 },
    OptSpec { long: "Linux", short: Some(b'L'), arg_kind: OptArgKind::None, val: b'L' as i32 },
    OptSpec { long: "output", short: Some(b'o'), arg_kind: OptArgKind::Required, val: b'o' as i32 },
    OptSpec { long: "backup-file", short: Some(b'O'), arg_kind: OptArgKind::Required, val: b'O' as i32 },
    OptSpec { long: "no-act", short: Some(b'n'), arg_kind: OptArgKind::None, val: b'n' as i32 },
    OptSpec { long: "partno", short: Some(b'N'), arg_kind: OptArgKind::Required, val: b'N' as i32 },
    OptSpec { long: "quiet", short: Some(b'q'), arg_kind: OptArgKind::None, val: b'q' as i32 },
    OptSpec { long: "reorder", short: Some(b'r'), arg_kind: OptArgKind::None, val: b'r' as i32 },
    OptSpec { long: "show-size", short: Some(b's'), arg_kind: OptArgKind::None, val: b's' as i32 },
    OptSpec { long: "list-types", short: Some(b'T'), arg_kind: OptArgKind::None, val: b'T' as i32 },
    OptSpec { long: "unit", short: Some(b'u'), arg_kind: OptArgKind::Required, val: b'u' as i32 },
    OptSpec { long: "verify", short: Some(b'V'), arg_kind: OptArgKind::None, val: b'V' as i32 },
    OptSpec { long: "label", short: Some(b'X'), arg_kind: OptArgKind::Required, val: b'X' as i32 },
    OptSpec { long: "label-nested", short: Some(b'Y'), arg_kind: OptArgKind::Required, val: b'Y' as i32 },
    OptSpec { long: "wipe", short: Some(b'w'), arg_kind: OptArgKind::Required, val: b'w' as i32 },
    OptSpec { long: "wipe-partitions", short: Some(b'W'), arg_kind: OptArgKind::Required, val: b'W' as i32 },
    OptSpec { long: "bytes", short: None, arg_kind: OptArgKind::None, val: 256 },
    OptSpec { long: "sector-size", short: None, arg_kind: OptArgKind::Required, val: 257 },
    OptSpec { long: "lock", short: None, arg_kind: OptArgKind::Optional, val: 258 },
    OptSpec { long: "delete", short: None, arg_kind: OptArgKind::None, val: 259 },
    OptSpec { long: "part-attrs", short: None, arg_kind: OptArgKind::None, val: 260 },
    OptSpec { long: "part-label", short: None, arg_kind: OptArgKind::None, val: 261 },
    OptSpec { long: "part-type", short: None, arg_kind: OptArgKind::None, val: 262 },
    OptSpec { long: "part-uuid", short: None, arg_kind: OptArgKind::None, val: 263 },
    OptSpec { long: "disk-id", short: None, arg_kind: OptArgKind::None, val: 264 },
    OptSpec { long: "discard-free", short: None, arg_kind: OptArgKind::None, val: 265 },
    OptSpec { long: "relocate", short: None, arg_kind: OptArgKind::Required, val: 266 },
    OptSpec { long: "color", short: None, arg_kind: OptArgKind::Optional, val: 267 },
    OptSpec { long: "move-data", short: None, arg_kind: OptArgKind::Optional, val: 268 },
    OptSpec { long: "move-use-fsync", short: None, arg_kind: OptArgKind::None, val: 269 },
    OptSpec { long: "no-reread", short: None, arg_kind: OptArgKind::None, val: 270 },
    OptSpec { long: "no-tell-kernel", short: None, arg_kind: OptArgKind::None, val: 271 },
    OptSpec { long: "", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
    OptSpec { long: "", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'v' as i32 },
];

const DOS_TYPES: [(&str, &str); 93] = [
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
];

const DOS_TYPES_TAIL: [(&str, &str); 5] = [
    ("f4", "SpeedStor"),
    ("f2", "DOS secondary"),
    ("f8", "EBBR protective"),
    ("fb", "VMware VMFS"),
    ("fc", "VMware VMKCORE"),
];

const DOS_TYPES_END: [(&str, &str); 3] = [
    ("fd", "Linux raid autodetect"),
    ("fe", "LANstep"),
    ("ff", "BBT"),
];

fn emit_out(sys: &mut dyn Sys, prog: &[u8], data: &[u8]) -> i32 {
    match write_stdout_checked(sys, prog, data, 1) {
        Ok(()) => 0,
        Err(rc) => rc,
    }
}

fn format_help(prog: &[u8]) -> Vec<u8> {
    let p = String::from_utf8_lossy(prog);
    format!(
        "\nUsage:\n {p} [options] <dev> [[-N] <part>]\n {p} [options] <command>\n\nDisplay or manipulate a disk partition table.\n\nCommands:\n -A, --activate <dev> [<part> ...] list or set bootable (P)MBR partitions\n -d, --dump <dev>                  dump partition table (usable for later input)\n -J, --json <dev>                  dump partition table in JSON format\n -B, --backup-pt-sectors <dev>     binary partition table backup (see -b and -O)\n -g, --show-geometry [<dev> ...]   list geometry of all or specified devices\n -l, --list [<dev> ...]            list partitions of each device\n -F, --list-free [<dev> ...]       list unpartitioned free areas of each device\n -r, --reorder <dev>               fix partitions order (by start offset)\n -s, --show-size [<dev> ...]       list sizes of all or specified devices\n -T, --list-types                  print the recognized types (see -X)\n -V, --verify [<dev> ...]          test whether partitions seem correct\n     --delete <dev> [<part> ...]   delete all or specified partitions\n\n --part-label <dev> <part> [<str>] print or change partition label\n --part-type <dev> <part> [<type>] print or change partition type\n --part-uuid <dev> <part> [<uuid>] print or change partition uuid\n --part-attrs <dev> <part> [<str>] print or change partition attributes\n\n --discard-free <dev>              discard (trim) unpartitioned areas\n --disk-id <dev> [<str>]           print or change disk label ID (UUID)\n --relocate <oper> <dev>           move partition header\n\nArguments:\n <dev>                     device (usually disk) path\n <part>                    partition number\n <type>                    partition type, GUID for GPT, hex for MBR\n\nOptions:\n -a, --append              append partitions to existing partition table\n -b, --backup              backup partition table sectors (see -O)\n     --bytes               print SIZE in bytes rather than in human readable format\n     --move-data[=<typescript>] move partition data after relocation (requires -N)\n     --move-use-fsync      use fsync after each write when move data\n -f, --force               disable all consistency checking\n     --color[=<when>]      colorize output (auto, always or never)\n                             colors are enabled by default\n     --sector-size <size>  physical and logical sector size\n     --lock[=<mode>]       use exclusive device lock (yes, no or nonblock)\n -N, --partno <num>        specify partition number\n -n, --no-act              do everything except write to device\n     --no-reread           do not check whether the device is in use\n     --no-tell-kernel      do not tell kernel about changes\n -O, --backup-file <path>  override default backup file name\n -o, --output <list>       output columns\n -q, --quiet               suppress extra info messages\n -w, --wipe <mode>         wipe signatures (auto, always or never)\n -W, --wipe-partitions <mode>  wipe signatures from new partitions (auto, always or never)\n -X, --label <name>        specify label type (dos, gpt, ...)\n -Y, --label-nested <name> specify nested label type (dos, bsd)\n\n -G, --show-pt-geometry    deprecated, alias to --show-geometry\n -L, --Linux               deprecated, only for backward compatibility\n -u, --unit S              deprecated, only sector unit is supported\n\n -h, --help                display this help\n -v, --version             display version\n\nAvailable output columns:\n gpt: Device Start End Sectors Size Type Type-UUID Attrs Name UUID\n dos: Device Start End Sectors Cylinders Size Type Id Attrs Boot End-C/H/S\n      Start-C/H/S\n bsd: Slice Start End Sectors Cylinders Size Type Bsize Cpg Fsize\n sgi: Device Start End Sectors Cylinders Size Type Id Attrs\n sun: Device Start End Sectors Cylinders Size Type Id Flags\n\nFor more details see sfdisk(8).\n"
    )
    .into_bytes()
}

pub(crate) fn fdisk_partname(dev: &str, nr: u32) -> String {
    if dev.as_bytes().last().is_some_and(u8::is_ascii_digit) {
        format!("{dev}p{nr}")
    } else {
        format!("{dev}{nr}")
    }
}

pub(crate) fn dos_type_name(id: u8) -> &'static str {
    let key = if id < 16 {
        format!(" {:x}", id)
    } else {
        format!("{id:02x}")
    };
    for &(code, name) in DOS_TYPES
        .iter()
        .chain(DOS_TYPES_TAIL.iter())
        .chain(DOS_TYPES_END.iter())
    {
        if code == key {
            return name;
        }
    }
    "unknown"
}

fn read_fd_slice(sys: &mut dyn Sys, fd: i32, off: u64, dst: &mut [u8]) -> usize {
    if sys.lseek_set(fd, off as i64).is_err() {
        return 0;
    }
    let mut got = 0usize;
    while got < dst.len() {
        match sys.read_fd(fd, &mut dst[got..]) {
            Ok(0) | Err(_) => break,
            Ok(n) => got += n,
        }
    }
    got
}

fn read_disk_opt(
    sys: &mut dyn Sys,
    prog: &[u8],
    dev: &[u8],
    sector_size: u64,
    label_filter: Option<&[u8]>,
) -> Option<(u64, Option<PartTable>)> {
    let fd = match sys.open_file_read(dev) {
        Ok(fd) => fd,
        Err(e) => {
            let mut err_ctx = b"cannot open ".to_vec();
            err_ctx.extend_from_slice(dev);
            let msg = format_error(prog, Some(e), &err_ctx);
            let _ = emit_stderr(sys, &msg);
            return None;
        }
    };
    let total = match sys.fstat_fd(fd) {
        Ok(st) if st.size > 0 => st.size as u64,
        _ => sys.blkdev_get_size_bytes(fd).unwrap_or(0),
    };
    let pt = probe_partition_table(total, sector_size, &[], label_filter, |off, dst| {
        read_fd_slice(sys, fd, off, dst)
    });
    let _ = sys.close_fd(fd);
    Some((total, pt))
}

fn read_disk_info(
    sys: &mut dyn Sys,
    prog: &[u8],
    dev: &[u8],
    sector_size: u64,
    label_filter: Option<&[u8]>,
) -> Option<(u64, PartTable)> {
    let (total, opt) = read_disk_opt(sys, prog, dev, sector_size, label_filter)?;
    if let Some(pt) = opt {
        Some((total, pt))
    } else {
        let msg = format!(
            "{}: {}: does not contain a recognized partition table\n",
            String::from_utf8_lossy(prog),
            String::from_utf8_lossy(dev)
        );
        let _ = emit_stderr(sys, msg.as_bytes());
        None
    }
}

fn format_gpt_attrs(attrs: u64) -> String {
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

fn parse_gpt_attrs(s: &str) -> Result<u64, String> {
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

fn render_scols_table(headers: &[&str], right: &[bool], rows: &[Vec<String>]) -> String {
    let ncols = headers.len();
    let widths: Vec<usize> = (0..ncols)
        .map(|ci| {
            let rmax = rows.iter().map(|r| r[ci].chars().count()).max().unwrap_or(0);
            headers[ci].len().max(rmax)
        })
        .collect();
    let mut out = String::new();
    for (ci, h) in headers.iter().enumerate() {
        if ci > 0 {
            out.push(' ');
        }
        if right[ci] {
            out.push_str(&format!("{h:>w$}", w = widths[ci]));
        } else if ci + 1 == ncols {
            out.push_str(h);
        } else {
            out.push_str(&format!("{h:<w$}", w = widths[ci]));
        }
    }
    out.push('\n');
    for row in rows {
        for (ci, cell) in row.iter().enumerate() {
            if ci > 0 {
                out.push(' ');
            }
            let clen = cell.chars().count();
            let pad = widths[ci].saturating_sub(clen);
            if ci + 1 == ncols && (!right[ci] || cell.is_empty()) {
                out.push_str(cell);
            } else if right[ci] {
                for _ in 0..pad {
                    out.push(' ');
                }
                out.push_str(cell);
            } else {
                out.push_str(cell);
                for _ in 0..pad {
                    out.push(' ');
                }
            }
        }
        out.push('\n');
    }
    out
}

fn render_disk_header(dev_s: &str, bytes: u64, sector_size: u64) -> String {
    let sectors = bytes / sector_size;
    let human_sz = String::from_utf8_lossy(&ul_size_to_human(bytes, true, true, true)).into_owned();
    format!(
        "Disk {dev_s}: {human_sz}, {bytes} bytes, {sectors} sectors\n\
         Units: sectors of 1 * {sector_size} = {sector_size} bytes\n\
         Sector size (logical/physical): {sector_size} bytes / {sector_size} bytes\n\
         I/O size (minimum/optimal): {sector_size} bytes / {sector_size} bytes\n"
    )
}

fn render_disklabel_section(dev_s: &str, sector_size: u64, pt: &PartTable) -> String {
    let mut out = format!("Disklabel type: {}\n", String::from_utf8_lossy(pt.scheme));
    if !pt.pt_uuid.is_empty() {
        if pt.scheme == b"gpt" {
            let up = String::from_utf8_lossy(&pt.pt_uuid).to_ascii_uppercase();
            out.push_str(&format!("Disk identifier: {up}\n"));
        } else {
            let prefix = if pt.scheme == b"dos" { "0x" } else { "" };
            out.push_str(&format!(
                "Disk identifier: {prefix}{}\n",
                String::from_utf8_lossy(&pt.pt_uuid)
            ));
        }
    }
    if pt.parts.is_empty() {
        return out;
    }
    out.push('\n');
    if pt.scheme == b"gpt" {
        let headers = ["Device", "Start", "End", "Sectors", "Size", "Type"];
        let right = [false, true, true, true, true, false];
        let rows: Vec<Vec<String>> = pt
            .parts
            .iter()
            .map(|p| {
                let end = p.start_sec.saturating_add(p.nr_sectors.saturating_sub(1));
                let sz = String::from_utf8_lossy(&ul_size_to_human(
                    p.nr_sectors.saturating_mul(sector_size),
                    false,
                    false,
                    false,
                ))
                .into_owned();
                let tname = String::from_utf8_lossy(gpt_part_type_name(&p.part_type)).into_owned();
                vec![
                    fdisk_partname(dev_s, p.nr),
                    format!("{}", p.start_sec),
                    format!("{end}"),
                    format!("{}", p.nr_sectors),
                    sz,
                    tname,
                ]
            })
            .collect();
        out.push_str(&render_scols_table(&headers, &right, &rows));
    } else if pt.scheme == b"dos" {
        let headers = ["Device", "Boot", "Start", "End", "Sectors", "Size", "Id", "Type"];
        let right = [false, false, true, true, true, true, true, false];
        let rows: Vec<Vec<String>> = pt
            .parts
            .iter()
            .map(|p| {
                let end = p.start_sec.saturating_add(p.nr_sectors.saturating_sub(1));
                let sz = String::from_utf8_lossy(&ul_size_to_human(
                    p.nr_sectors.saturating_mul(sector_size),
                    false,
                    false,
                    false,
                ))
                .into_owned();
                let boot_flag = p
                    .flags
                    .strip_prefix(b"0x")
                    .and_then(|h| core::str::from_utf8(h).ok())
                    .and_then(|s| u8::from_str_radix(s, 16).ok())
                    .is_some_and(mbr_part_bootable);
                let tid = p
                    .part_type
                    .strip_prefix(b"0x")
                    .and_then(|h| core::str::from_utf8(h).ok())
                    .and_then(|s| u8::from_str_radix(s, 16).ok())
                    .unwrap_or(0);
                vec![
                    fdisk_partname(dev_s, p.nr),
                    String::from(if boot_flag { "*" } else { "" }),
                    format!("{}", p.start_sec),
                    format!("{end}"),
                    format!("{}", p.nr_sectors),
                    sz,
                    format!("{tid:x}"),
                    String::from(dos_type_name(tid)),
                ]
            })
            .collect();
        out.push_str(&render_scols_table(&headers, &right, &rows));
    } else {
        let headers = ["Device", "Start", "End", "Sectors", "Size", "Type"];
        let right = [false, true, true, true, true, false];
        let rows: Vec<Vec<String>> = pt
            .parts
            .iter()
            .map(|p| {
                let end = p.start_sec.saturating_add(p.nr_sectors.saturating_sub(1));
                let sz = String::from_utf8_lossy(&ul_size_to_human(
                    p.nr_sectors.saturating_mul(sector_size),
                    false,
                    false,
                    false,
                ))
                .into_owned();
                vec![
                    fdisk_partname(dev_s, p.nr),
                    format!("{}", p.start_sec),
                    format!("{end}"),
                    format!("{}", p.nr_sectors),
                    sz,
                    String::from_utf8_lossy(&p.part_type).into_owned(),
                ]
            })
            .collect();
        out.push_str(&render_scols_table(&headers, &right, &rows));
    }
    out
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SfdiskCmd {
    Default,
    ListTypes,
    Dump,
    Json,
    List,
    ListFree,
    ShowSize,
    Verify,
    ShowGeometry,
    Delete,
    PartAttrs,
    PartLabel,
    PartType,
    PartUuid,
    DiskId,
    DiscardFree,
    Relocate,
    Activate,
    Reorder,
    BackupPt,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SfdiskWipeMode {
    Auto,
    Always,
    Never,
}

fn parse_script_sectors(prog: &[u8], tok: &str, sector_size: u64) -> Option<u64> {
    let t = tok.trim().strip_prefix('+').unwrap_or(tok.trim());
    if t.is_empty() {
        return None;
    }
    if let Some(secs) = t.strip_suffix('S').or_else(|| t.strip_suffix('s')) {
        return secs.parse::<u64>().ok();
    }
    if t.bytes().all(|b| b.is_ascii_digit()) {
        return t.parse::<u64>().ok();
    }
    parse_ul_size_or_err(prog, t.as_bytes(), b"invalid size")
        .ok()
        .map(|bytes| bytes / sector_size)
}

fn split_csv_quoted(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut esc = false;
    for ch in line.chars() {
        if esc {
            cur.push(ch);
            esc = false;
            continue;
        }
        if ch == '\\' && in_quotes {
            esc = true;
            continue;
        }
        if ch == '"' {
            in_quotes = !in_quotes;
            cur.push(ch);
        } else if ch == ',' && !in_quotes {
            fields.push(core::mem::take(&mut cur));
        } else {
            cur.push(ch);
        }
    }
    if !cur.trim().is_empty() || !fields.is_empty() {
        fields.push(cur);
    }
    fields
}

fn strip_quotes(s: &str) -> &str {
    let t = s.trim();
    if t.len() >= 2 && t.starts_with('"') && t.ends_with('"') {
        &t[1..t.len() - 1]
    } else {
        t
    }
}

fn strip_unquoted_comment(line: &str) -> &str {
    let mut in_quotes = false;
    for (idx, ch) in line.char_indices() {
        if ch == '"' {
            in_quotes = !in_quotes;
        } else if ch == '#' && !in_quotes {
            return &line[..idx];
        }
    }
    line
}

struct PendingGptPart {
    nr: u32,
    start: u64,
    size: u64,
    type_guid: [u8; 16],
    part_guid: [u8; 16],
    attrs: u64,
    name: Vec<u16>,
}

fn encode_utf16_name(name: &str) -> Vec<u16> {
    name.encode_utf16().take(36).collect()
}

fn pseudo_guid_from_seed(seed: u64) -> [u8; 16] {
    let mut x = seed ^ 0x9e37_79b9_7f4a_7c15;
    let mut out = [0u8; 16];
    for chunk in out.chunks_exact_mut(4) {
        x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        chunk.copy_from_slice(&((x >> 32) as u32).to_le_bytes());
    }
    // Set UUID v4 / RFC 4122 bits on mixed-endian representation
    out[7] = (out[7] & 0x0f) | 0x40;
    out[8] = (out[8] & 0x3f) | 0x80;
    out
}

fn gpt_entry_array_sectors(sector_size: u64) -> u64 {
    (128u64 * 128).div_ceil(sector_size.max(512))
}

fn validate_gpt_parts(
    parts: &[PendingGptPart],
    first_usable: u64,
    last_usable: u64,
) -> Result<(), &'static str> {
    if first_usable > last_usable {
        return Err("usable LBA range is empty");
    }
    let mut intervals: Vec<(u64, u64)> = Vec::with_capacity(parts.len());
    for p in parts {
        if p.size == 0 {
            continue;
        }
        if p.nr == 0 || p.nr > 128 {
            return Err("partition number out of GPT range (1..=128)");
        }
        let Some(end) = p.start.checked_add(p.size - 1) else {
            return Err("partition sector range overflow");
        };
        if p.start < first_usable || end > last_usable {
            return Err("partition out of usable GPT LBA bounds");
        }
        for &(s, e) in &intervals {
            if p.start <= e && s <= end {
                return Err("overlapping GPT partitions");
            }
        }
        intervals.push((p.start, end));
    }
    Ok(())
}

fn write_gpt_image(
    sys: &mut dyn Sys,
    fd: i32,
    total_bytes: u64,
    sector_size: u64,
    disk_guid: [u8; 16],
    first_usable: u64,
    last_usable: u64,
    parts: &[PendingGptPart],
) -> bool {
    let total_sectors = total_bytes / sector_size;
    let ent_arr_sectors = gpt_entry_array_sectors(sector_size);
    let min_first = 2u64.saturating_add(ent_arr_sectors);
    let Some(max_last) = total_sectors.checked_sub(min_first) else {
        return false;
    };
    if first_usable < min_first
        || last_usable > max_last
        || validate_gpt_parts(parts, first_usable, last_usable).is_err()
    {
        return false;
    }
    // Protective MBR at LBA 0
    let mut pmbr = [0u8; 512];
    pmbr[446 + 1] = 0x00;
    pmbr[446 + 2] = 0x02;
    pmbr[446 + 3] = 0x00;
    pmbr[446 + 4] = 0xee;
    pmbr[446 + 5] = 0xff;
    pmbr[446 + 6] = 0xff;
    pmbr[446 + 7] = 0xff;
    pmbr[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
    let pmbr_sz = (total_sectors - 1).min(u32::MAX as u64) as u32;
    pmbr[446 + 12..446 + 16].copy_from_slice(&pmbr_sz.to_le_bytes());
    pmbr[510] = 0x55;
    pmbr[511] = 0xaa;
    if sys.pwrite_fd(fd, &pmbr, 0).is_err() {
        return false;
    }

    // Build 128 x 128-byte partition entries array (16 KiB = ent_arr_sectors sectors)
    let mut ents = vec![0u8; 128 * 128];
    for p in parts {
        if p.nr == 0 || p.nr > 128 || p.size == 0 {
            continue;
        }
        let off = (p.nr as usize - 1) * 128;
        ents[off..off + 16].copy_from_slice(&p.type_guid);
        ents[off + 16..off + 32].copy_from_slice(&p.part_guid);
        ents[off + 32..off + 40].copy_from_slice(&p.start.to_le_bytes());
        ents[off + 40..off + 48].copy_from_slice(&(p.start + p.size - 1).to_le_bytes());
        ents[off + 48..off + 56].copy_from_slice(&p.attrs.to_le_bytes());
        for (ni, &u) in p.name.iter().take(36).enumerate() {
            ents[off + 56 + ni * 2..off + 58 + ni * 2].copy_from_slice(&u.to_le_bytes());
        }
    }
    let ents_crc = crc32b_ieee(&ents);

    let bak_hdr_lba = total_sectors - 1;
    let bak_ent_lba = total_sectors - 1 - ent_arr_sectors;

    let build_hdr = |my_lba: u64, alt_lba: u64, ent_lba: u64| -> Vec<u8> {
        let mut h = vec![0u8; sector_size as usize];
        h[0..8].copy_from_slice(b"EFI PART");
        h[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
        h[12..16].copy_from_slice(&92u32.to_le_bytes());
        // [16..20] crc = 0 during computation
        h[24..32].copy_from_slice(&my_lba.to_le_bytes());
        h[32..40].copy_from_slice(&alt_lba.to_le_bytes());
        h[40..48].copy_from_slice(&first_usable.to_le_bytes());
        h[48..56].copy_from_slice(&last_usable.to_le_bytes());
        h[56..72].copy_from_slice(&disk_guid);
        h[72..80].copy_from_slice(&ent_lba.to_le_bytes());
        h[80..84].copy_from_slice(&128u32.to_le_bytes());
        h[84..88].copy_from_slice(&128u32.to_le_bytes());
        h[88..92].copy_from_slice(&ents_crc.to_le_bytes());
        let hcrc = crc32b_ieee(&h[0..92]);
        h[16..20].copy_from_slice(&hcrc.to_le_bytes());
        h
    };

    let pri_hdr = build_hdr(1, bak_hdr_lba, 2);
    let bak_hdr = build_hdr(bak_hdr_lba, 1, bak_ent_lba);

    let ok = sys.pwrite_fd(fd, &pri_hdr, sector_size as i64).is_ok()
        && sys.pwrite_fd(fd, &ents, (2 * sector_size) as i64).is_ok()
        && sys.pwrite_fd(fd, &ents, (bak_ent_lba * sector_size) as i64).is_ok()
        && sys.pwrite_fd(fd, &bak_hdr, (bak_hdr_lba * sector_size) as i64).is_ok();
    if !ok {
        return false;
    }
    if let Err(e) = sys.fsync_fd(fd, false) {
        if e != 22 && e != 38 {
            return false;
        }
    }
    true
}

fn pwrite_all_fd(sys: &mut dyn Sys, fd: i32, off: u64, data: &[u8]) -> Result<(), i32> {
    let mut sent = 0usize;
    while sent < data.len() {
        let n = sys.pwrite_fd(fd, &data[sent..], (off + sent as u64) as i64)?;
        if n == 0 {
            return Err(5);
        }
        sent += n;
    }
    Ok(())
}

fn fsync_checked(sys: &mut dyn Sys, fd: i32) -> Result<(), i32> {
    match sys.fsync_fd(fd, false) {
        Ok(()) | Err(22) | Err(38) => Ok(()),
        Err(e) => Err(e),
    }
}

fn reread_pt_if_blkdev(sys: &mut dyn Sys, fd: i32, skip: bool) {
    if skip {
        return;
    }
    if let Ok(st) = sys.fstat_fd(fd) {
        if (st.mode & 0o170000) == 0o060000 {
            let _ = sys.ioctl_val(fd, 0x125f, 0);
            sys.sync_all();
        }
    }
}

fn parse_dos_type_byte(s: &str) -> Option<u8> {
    match s.to_ascii_uppercase().as_str() {
        "L" | "LINUX" => Some(0x83),
        "S" | "SWAP" => Some(0x82),
        "E" | "EXTENDED" => Some(0x05),
        "U" | "UEFI" => Some(0xef),
        _ => {
            let hs = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
            u8::from_str_radix(hs, 16).ok().filter(|&b| b != 0)
        }
    }
}

fn modify_gpt_table<F>(
    sys: &mut dyn Sys,
    fd: i32,
    sector_size: u64,
    mut edit: F,
) -> Result<(), &'static str>
where
    F: FnMut(&mut [u8], &mut [u8], usize, usize) -> Result<(), &'static str>,
{
    let mut pri_hdr = vec![0u8; sector_size.max(512) as usize];
    if read_fd_slice(sys, fd, sector_size, &mut pri_hdr) < 92 || &pri_hdr[0..8] != b"EFI PART" {
        return Err("missing primary GPT header");
    }
    let hdr_sz = (u32::from_le_bytes([pri_hdr[12], pri_hdr[13], pri_hdr[14], pri_hdr[15]]) as usize)
        .clamp(92, pri_hdr.len());
    let alt_lba = u64::from_le_bytes(pri_hdr[32..40].try_into().unwrap_or([0; 8]));
    let pri_ent_lba = u64::from_le_bytes(pri_hdr[72..80].try_into().unwrap_or([0; 8]));
    let num_ent = u32::from_le_bytes([pri_hdr[80], pri_hdr[81], pri_hdr[82], pri_hdr[83]]) as usize;
    let ent_sz = u32::from_le_bytes([pri_hdr[84], pri_hdr[85], pri_hdr[86], pri_hdr[87]]) as usize;
    if ent_sz < 128 || ent_sz > 512 || num_ent == 0 || num_ent > 1024 {
        return Err("invalid GPT header geometry");
    }
    let arr_len = num_ent * ent_sz;
    let mut ents = vec![0u8; arr_len];
    if read_fd_slice(sys, fd, pri_ent_lba.saturating_mul(sector_size), &mut ents) < arr_len {
        return Err("failed to read GPT partition entries");
    }

    edit(&mut pri_hdr[..hdr_sz], &mut ents, num_ent, ent_sz)?;

    let ents_crc = crc32b_ieee(&ents);
    pri_hdr[88..92].copy_from_slice(&ents_crc.to_le_bytes());
    pri_hdr[16..20].fill(0);
    let pri_crc = crc32b_ieee(&pri_hdr[..hdr_sz]);
    pri_hdr[16..20].copy_from_slice(&pri_crc.to_le_bytes());

    if pwrite_all_fd(sys, fd, pri_ent_lba.saturating_mul(sector_size), &ents).is_err()
        || pwrite_all_fd(sys, fd, sector_size, &pri_hdr[..hdr_sz]).is_err()
    {
        return Err("failed to write primary GPT header/entries");
    }

    if alt_lba > 1 {
        let mut bak_hdr = vec![0u8; sector_size.max(512) as usize];
        let bak_off = alt_lba.saturating_mul(sector_size);
        if read_fd_slice(sys, fd, bak_off, &mut bak_hdr) >= hdr_sz && &bak_hdr[0..8] == b"EFI PART" {
            let bak_ent_lba = u64::from_le_bytes(bak_hdr[72..80].try_into().unwrap_or([0; 8]));
            if pwrite_all_fd(sys, fd, bak_ent_lba.saturating_mul(sector_size), &ents).is_err() {
                return Err("failed to write backup GPT entries");
            }
            // Mirror mutable header metadata from primary header into backup header
            bak_hdr[40..48].copy_from_slice(&pri_hdr[40..48]);
            bak_hdr[48..56].copy_from_slice(&pri_hdr[48..56]);
            bak_hdr[56..72].copy_from_slice(&pri_hdr[56..72]);
            bak_hdr[88..92].copy_from_slice(&ents_crc.to_le_bytes());
            bak_hdr[16..20].fill(0);
            let bak_crc = crc32b_ieee(&bak_hdr[..hdr_sz]);
            bak_hdr[16..20].copy_from_slice(&bak_crc.to_le_bytes());
            if pwrite_all_fd(sys, fd, bak_off, &bak_hdr[..hdr_sz]).is_err() {
                return Err("failed to write backup GPT header");
            }
        }
    }
    fsync_checked(sys, fd).map_err(|_| "fsync failed")?;
    Ok(())
}

fn load_existing_gpt_table(
    sys: &mut dyn Sys,
    dev: &[u8],
    sector_size: u64,
) -> Option<([u8; 16], u64, u64, Vec<PendingGptPart>)> {
    let fd = sys.open_file_read(dev).ok()?;
    let mut pri_hdr = vec![0u8; sector_size.max(512) as usize];
    if read_fd_slice(sys, fd, sector_size, &mut pri_hdr) < 92 || &pri_hdr[0..8] != b"EFI PART" {
        let _ = sys.close_fd(fd);
        return None;
    }
    let first_u = u64::from_le_bytes(pri_hdr[40..48].try_into().unwrap_or([0; 8]));
    let last_u = u64::from_le_bytes(pri_hdr[48..56].try_into().unwrap_or([0; 8]));
    let mut dguid = [0u8; 16];
    dguid.copy_from_slice(&pri_hdr[56..72]);
    let pri_ent_lba = u64::from_le_bytes(pri_hdr[72..80].try_into().unwrap_or([0; 8]));
    let budget = crate::security_gate::resource_budget_for_env(b"sfdisk", sys);
    let max_ents = budget
        .max_entries
        .min(rustbox_core::limits::MAX_PART_ENTRIES) as usize;
    let max_arr_bytes = budget.max_item_bytes.min(16 * 1024 * 1024) as usize;
    let num_ent = u32::from_le_bytes([pri_hdr[80], pri_hdr[81], pri_hdr[82], pri_hdr[83]]) as usize;
    let ent_sz = u32::from_le_bytes([pri_hdr[84], pri_hdr[85], pri_hdr[86], pri_hdr[87]]) as usize;
    if ent_sz < 128 || ent_sz > 512 || num_ent == 0 || num_ent > max_ents {
        let _ = sys.close_fd(fd);
        return None;
    }
    let Ok(arr_len) = rustbox_core::limits::checked_alloc_bytes(num_ent, ent_sz, max_arr_bytes)
    else {
        let _ = sys.close_fd(fd);
        return None;
    };
    let Ok(mut ents) = rustbox_core::limits::try_alloc_zeroed(arr_len, max_arr_bytes) else {
        let _ = sys.close_fd(fd);
        return None;
    };
    if read_fd_slice(sys, fd, pri_ent_lba.saturating_mul(sector_size), &mut ents) < arr_len {
        let _ = sys.close_fd(fd);
        return None;
    }
    let _ = sys.close_fd(fd);
    let mut parts = Vec::new();
    for i in 0..num_ent {
        let off = i * ent_sz;
        let e = &ents[off..off + 128];
        if e[0..16].iter().all(|&b| b == 0) {
            continue;
        }
        let mut type_guid = [0u8; 16];
        type_guid.copy_from_slice(&e[0..16]);
        let mut part_guid = [0u8; 16];
        part_guid.copy_from_slice(&e[16..32]);
        let start = u64::from_le_bytes(e[32..40].try_into().unwrap_or([0; 8]));
        let end = u64::from_le_bytes(e[40..48].try_into().unwrap_or([0; 8]));
        let attrs = u64::from_le_bytes(e[48..56].try_into().unwrap_or([0; 8]));
        let mut name = Vec::new();
        for ni in 0..36 {
            let u = u16::from_le_bytes([e[56 + ni * 2], e[57 + ni * 2]]);
            if u == 0 {
                break;
            }
            name.push(u);
        }
        if end >= start {
            parts.push(PendingGptPart {
                nr: (i + 1) as u32,
                start,
                size: end - start + 1,
                type_guid,
                part_guid,
                attrs,
                name,
            });
        }
    }
    Some((dguid, first_u, last_u, parts))
}

fn load_existing_dos_table(
    sys: &mut dyn Sys,
    dev: &[u8],
) -> Option<(u32, Vec<(PendingGptPart, u8, bool)>)> {
    let fd = sys.open_file_read(dev).ok()?;
    let mut mbr = [0u8; 512];
    let n = read_fd_slice(sys, fd, 0, &mut mbr);
    let _ = sys.close_fd(fd);
    if n < 512 || mbr[510] != 0x55 || mbr[511] != 0xaa {
        return None;
    }
    let disk_id = u32::from_le_bytes([mbr[440], mbr[441], mbr[442], mbr[443]]);
    let default_tguid = parse_gpt_guid(b"0FC63DAF-8483-4772-8E79-3D69D8477DE4").unwrap_or([0; 16]);
    let mut parts = Vec::new();
    for i in 0..4usize {
        let off = 446 + i * 16;
        let ptype = mbr[off + 4];
        let start = u64::from(u32::from_le_bytes([mbr[off + 8], mbr[off + 9], mbr[off + 10], mbr[off + 11]]));
        let size = u64::from(u32::from_le_bytes([mbr[off + 12], mbr[off + 13], mbr[off + 14], mbr[off + 15]]));
        if ptype == 0 || size == 0 {
            continue;
        }
        let bootable = mbr_part_bootable(mbr[off]);
        parts.push((
            PendingGptPart {
                nr: (i + 1) as u32,
                start,
                size,
                type_guid: default_tguid,
                part_guid: [0; 16],
                attrs: 0,
                name: Vec::new(),
            },
            ptype,
            bootable,
        ));
    }
    Some((disk_id, parts))
}

fn wipe_range_signatures(
    sys: &mut dyn Sys,
    fd: i32,
    base_off: u64,
    range_len: u64,
    sector_size: u64,
    include_pt: bool,
) -> Result<(), i32> {
    if range_len == 0 {
        return Ok(());
    }
    let mut to_wipe: Vec<(u64, usize)> = Vec::new();
    {
        let mut read_at = |off: u64, buf: &mut [u8]| -> usize {
            if off >= range_len {
                return 0;
            }
            let max_n = (range_len - off).min(buf.len() as u64) as usize;
            read_fd_slice(sys, fd, base_off.saturating_add(off), &mut buf[..max_n])
        };
        for sb in probe_superblocks(range_len, &[], &mut read_at) {
            if !sb.magic_bytes.is_empty()
                && sb.magic_offset.saturating_add(sb.magic_bytes.len() as u64) <= range_len
            {
                to_wipe.push((base_off.saturating_add(sb.magic_offset), sb.magic_bytes.len()));
            }
        }
        if include_pt {
            let ssz = sector_size.max(512);
            let mut hidden: Vec<(u64, u64)> = Vec::new();
            for _ in 0..8 {
                let Some(pt) = probe_partition_table(range_len, ssz, &hidden, None, |off, buf| {
                    read_at(off, buf)
                }) else {
                    break;
                };
                if pt.magic_bytes.is_empty() {
                    break;
                }
                hidden.push((pt.magic_offset, pt.magic_bytes.len() as u64));
                if pt.magic_offset.saturating_add(pt.magic_bytes.len() as u64) <= range_len {
                    to_wipe.push((base_off.saturating_add(pt.magic_offset), pt.magic_bytes.len()));
                }
                if pt.scheme == b"gpt" && range_len >= ssz.saturating_mul(2) {
                    let bak_rel = (range_len / ssz - 1).saturating_mul(ssz);
                    let mut sig = [0u8; 8];
                    if read_at(bak_rel, &mut sig) == 8 && &sig == b"EFI PART" {
                        to_wipe.push((base_off.saturating_add(bak_rel), 8));
                    }
                }
            }
        }
    }
    for (abs_off, len) in to_wipe {
        let zeros = vec![0u8; len];
        pwrite_all_fd(sys, fd, abs_off, &zeros)?;
    }
    Ok(())
}

fn write_pt_backup(
    sys: &mut dyn Sys,
    dev: &[u8],
    backup_file: Option<&[u8]>,
    sector_size: u64,
    total_bytes: u64,
) -> Result<Vec<u8>, i32> {
    let fd = sys.open_file_read(dev)?;
    let nbytes = total_bytes.min(sector_size.saturating_mul(34)) as usize;
    let mut buf = vec![0u8; nbytes];
    let got = read_fd_slice(sys, fd, 0, &mut buf);
    let _ = sys.close_fd(fd);
    buf.truncate(got);

    let dest: Vec<u8> = if let Some(p) = backup_file {
        p.to_vec()
    } else {
        let home = sys.env_var(b"HOME").unwrap_or_else(|| b"/tmp".to_vec());
        let base = dev
            .rsplit(|&b| b == b'/')
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or(b"disk");
        let mut out = home;
        if !out.ends_with(b"/") {
            out.push(b'/');
        }
        out.extend_from_slice(b"sfdisk-");
        out.extend_from_slice(base);
        out.extend_from_slice(b"-0x00000000.bak");
        out
    };
    let out_fd = sys.open_create_mode(&dest, 0o600, true, false)?;
    let wr = pwrite_all_fd(sys, out_fd, 0, &buf);
    let cl = sys.close_fd(out_fd);
    wr?;
    cl?;
    Ok(dest)
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let prog = short_program_name(program_name);
    let parsed = match parse_getopt_long(
        prog,
        args,
        &SPECS,
        GetoptMode::Permute,
        is_posixly_correct(sys),
        current_locale(sys),
    ) {
        Ok(p) => p,
        Err(e) => {
            let _ = emit_stderr(sys, &e.stderr);
            return 1;
        }
    };

    let mut cmd = SfdiskCmd::Default;
    let mut no_act = false;
    let mut quiet = false;
    let mut force = false;
    let mut no_reread = false;
    let mut no_tell_kernel = false;
    let mut append_mode = false;
    let mut partno_opt: Option<u32> = None;
    let mut do_backup = false;
    let mut backup_file: Option<Vec<u8>> = None;
    let mut relocate_oper: Option<Vec<u8>> = None;
    let mut wipe_mode = SfdiskWipeMode::Auto;
    let mut wipe_parts_mode = SfdiskWipeMode::Auto;
    let mut lock_mode = crate::common::DeviceLockMode::No;
    let mut sector_size = 512u64;
    let mut label_filter: Option<Vec<u8>> = None;

    for ev in parsed.events {
        match ev {
            OptEvent::Help => {
                let h = format_help(prog);
                return emit_out(sys, prog, &h);
            }
            OptEvent::Version => {
                let v = format_ul_version(prog);
                return emit_out(sys, prog, &v);
            }
            OptEvent::Option { val, arg } => match val {
                84 => cmd = SfdiskCmd::ListTypes,
                100 => cmd = SfdiskCmd::Dump,
                74 => cmd = SfdiskCmd::Json,
                108 => cmd = SfdiskCmd::List,
                70 => cmd = SfdiskCmd::ListFree,
                115 => cmd = SfdiskCmd::ShowSize,
                86 => cmd = SfdiskCmd::Verify,
                103 | 71 => cmd = SfdiskCmd::ShowGeometry,
                65 => cmd = SfdiskCmd::Activate,
                114 => cmd = SfdiskCmd::Reorder,
                66 => cmd = SfdiskCmd::BackupPt,
                97 => append_mode = true,
                98 => do_backup = true,
                79 => backup_file = arg.map(|a| a.to_vec()),
                78 => {
                    let Some(n) = arg
                        .and_then(|a| core::str::from_utf8(a).ok())
                        .and_then(|s| s.parse::<u32>().ok())
                        .filter(|&v| v > 0)
                    else {
                        let msg = format!(
                            "{}: invalid partition number\n",
                            String::from_utf8_lossy(prog)
                        );
                        let _ = emit_stderr(sys, msg.as_bytes());
                        return 1;
                    };
                    partno_opt = Some(n);
                }
                119 | 87 => {
                    let mode = arg.unwrap_or(b"");
                    let parsed_m = match mode {
                        b"never" => SfdiskWipeMode::Never,
                        b"auto" => SfdiskWipeMode::Auto,
                        b"always" => SfdiskWipeMode::Always,
                        _ => {
                            let msg = format!(
                                "{}: unsupported wipe mode '{}'\n",
                                String::from_utf8_lossy(prog),
                                String::from_utf8_lossy(mode)
                            );
                            let _ = emit_stderr(sys, msg.as_bytes());
                            return 1;
                        }
                    };
                    if val == 119 {
                        wipe_mode = parsed_m;
                    } else {
                        wipe_parts_mode = parsed_m;
                    }
                }
                102 => force = true,
                110 => no_act = true,
                113 => quiet = true,
                258 => match crate::common::parse_device_lock_mode(arg) {
                    Ok(m) => lock_mode = m,
                    Err(()) => {
                        let msg = format!(
                            "{}: unsupported lock mode\n",
                            String::from_utf8_lossy(prog)
                        );
                        let _ = emit_stderr(sys, msg.as_bytes());
                        return 1;
                    }
                },
                270 => no_reread = true,
                271 => no_tell_kernel = true,
                88 => label_filter = arg.map(|a| a.to_vec()),
                257 => {
                    if let Some(v) = arg.and_then(|a| core::str::from_utf8(a).ok()).and_then(|s| s.parse::<u64>().ok()) {
                        if v >= 512 && v.is_power_of_two() {
                            sector_size = v;
                        }
                    }
                }
                259 => cmd = SfdiskCmd::Delete,
                260 => cmd = SfdiskCmd::PartAttrs,
                261 => cmd = SfdiskCmd::PartLabel,
                262 => cmd = SfdiskCmd::PartType,
                263 => cmd = SfdiskCmd::PartUuid,
                264 => cmd = SfdiskCmd::DiskId,
                265 => cmd = SfdiskCmd::DiscardFree,
                266 => {
                    cmd = SfdiskCmd::Relocate;
                    relocate_oper = arg.map(|a| a.to_vec());
                }
                104 => {
                    let h = format_help(prog);
                    return emit_out(sys, prog, &h);
                }
                118 => {
                    let v = format_ul_version(prog);
                    return emit_out(sys, prog, &v);
                }
                89 | 268 | 269 => {
                    let msg = format!(
                        "{}: --move-data / --label-nested is not supported (refusing to risk destructive data relocation)\n",
                        String::from_utf8_lossy(prog)
                    );
                    let _ = emit_stderr(sys, msg.as_bytes());
                    return 1;
                }
                _ => {}
            },
        }
    }

    if append_mode && partno_opt.is_some() {
        let msg = format!(
            "{}: options --append and --partno are mutually exclusive\n",
            String::from_utf8_lossy(prog)
        );
        let _ = emit_stderr(sys, msg.as_bytes());
        return 1;
    }

    if cmd == SfdiskCmd::ListTypes {
        let mut out = String::from("Id  Name\n\n");
        for (id, name) in DOS_TYPES
            .iter()
            .chain(DOS_TYPES_TAIL.iter())
            .chain(DOS_TYPES_END.iter())
        {
            out.push_str(&format!("{id}  {name}\n"));
        }
        return emit_out(sys, prog, out.as_bytes());
    }

    let filter_ref = label_filter.as_deref();

    if cmd == SfdiskCmd::Dump || cmd == SfdiskCmd::Json {
        let Some(dev) = parsed.operands.first() else {
            let msg = format!("{}: no disk device specified\n", String::from_utf8_lossy(prog));
            let _ = emit_stderr(sys, msg.as_bytes());
            return 1;
        };
        let Some((_total, pt)) = read_disk_info(sys, prog, dev, sector_size, filter_ref) else {
            return 1;
        };
        let dev_s = String::from_utf8_lossy(dev);
        if cmd == SfdiskCmd::Json {
            let mut out = format!(
                "{{\"partitiontable\":{{\"label\":\"{}\",\"id\":\"{}\",\"device\":\"{}\",\"unit\":\"sectors\",\"sectorsize\":{},\"partitions\":[",
                String::from_utf8_lossy(pt.scheme),
                String::from_utf8_lossy(&pt.pt_uuid),
                dev_s,
                sector_size
            );
            for (idx, p) in pt.parts.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                out.push_str(&format!(
                    "{{\"node\":\"{}\",\"start\":{},\"size\":{},\"type\":\"{}\"}}",
                    fdisk_partname(&dev_s, p.nr),
                    p.start_sec,
                    p.nr_sectors,
                    String::from_utf8_lossy(&p.part_type)
                ));
            }
            out.push_str("]}}\n");
            return emit_out(sys, prog, out.as_bytes());
        }
        let mut out = format!(
            "label: {}\nlabel-id: 0x{}\ndevice: {}\nunit: sectors\n\n",
            String::from_utf8_lossy(pt.scheme),
            String::from_utf8_lossy(&pt.pt_uuid),
            dev_s
        );
        for p in &pt.parts {
            let boot_flag = p
                .flags
                .strip_prefix(b"0x")
                .and_then(|h| core::str::from_utf8(h).ok())
                .and_then(|s| u8::from_str_radix(s, 16).ok())
                .is_some_and(mbr_part_bootable);
            let boot = if boot_flag { ", bootable" } else { "" };
            out.push_str(&format!(
                "{} : start={:>10}, size={:>10}, type={}{boot}\n",
                fdisk_partname(&dev_s, p.nr),
                p.start_sec,
                p.nr_sectors,
                String::from_utf8_lossy(&p.part_type)
            ));
        }
        return emit_out(sys, prog, out.as_bytes());
    }

    if matches!(cmd, SfdiskCmd::List | SfdiskCmd::ListFree | SfdiskCmd::ShowSize | SfdiskCmd::Verify | SfdiskCmd::ShowGeometry) {
        if parsed.operands.is_empty() {
            return 0;
        }
        let mut out = String::new();
        let mut total_kb = 0u64;
        for &dev in &parsed.operands {
            let dev_s = String::from_utf8_lossy(dev);
            let Some((bytes, pt_opt)) = read_disk_opt(sys, prog, dev, sector_size, filter_ref) else {
                return 1;
            };
            if cmd == SfdiskCmd::ShowSize {
                let kb = bytes / 1024;
                total_kb += kb;
                out.push_str(&format!("{kb}\n"));
                continue;
            }
            if cmd == SfdiskCmd::ShowGeometry {
                let sectors = bytes / sector_size;
                let heads = 255u64;
                let spt = 63u64;
                let cyls = (sectors / (heads * spt)).max(1);
                out.push_str(&format!("{dev_s}: {cyls} cylinders, {heads} heads, {spt} sectors/track\n"));
                continue;
            }
            if cmd == SfdiskCmd::List {
                out.push_str(&render_disk_header(&dev_s, bytes, sector_size));
                if let Some(ref pt) = pt_opt {
                    out.push_str(&render_disklabel_section(&dev_s, sector_size, pt));
                }
                continue;
            }
            let Some(pt) = pt_opt else {
                let msg = format!(
                    "{}: {}: does not contain a recognized partition table\n",
                    String::from_utf8_lossy(prog),
                    dev_s
                );
                let _ = emit_stderr(sys, msg.as_bytes());
                return 1;
            };
            let sectors = bytes / sector_size;
            if cmd == SfdiskCmd::Verify {
                let mut err = false;
                for p in &pt.parts {
                    if p.start_sec + p.nr_sectors > sectors {
                        out.push_str(&format!("{}: partition exceeds disk size\n", fdisk_partname(&dev_s, p.nr)));
                        err = true;
                    }
                }
                if !err {
                    out.push_str(&format!("{dev_s}: No errors detected.\n"));
                } else {
                    let _ = emit_out(sys, prog, out.as_bytes());
                    return 1;
                }
                continue;
            }
            if cmd == SfdiskCmd::ListFree {
                out.push_str(&format!("Unpartitioned space {dev_s}: 0 B, {sectors} sectors\nStart   End Sectors Size\n"));
                let mut cursor = 2048u64.min(sectors);
                let mut sorted: Vec<(u64, u64)> = pt.parts.iter().map(|p| (p.start_sec, p.start_sec + p.nr_sectors)).collect();
                sorted.sort_unstable();
                for (st, en) in sorted {
                    if st > cursor {
                        out.push_str(&format!("{cursor:>7} {:>7} {:>7} {}B\n", st - 1, st - cursor, (st - cursor) * sector_size));
                    }
                    cursor = cursor.max(en);
                }
                if cursor < sectors {
                    out.push_str(&format!("{cursor:>7} {:>7} {:>7} {}B\n", sectors - 1, sectors - cursor, (sectors - cursor) * sector_size));
                }
                continue;
            }
        }
        if cmd == SfdiskCmd::ShowSize && parsed.operands.len() > 1 {
            out.push_str(&format!("total: {total_kb} blocks\n"));
        }
        return emit_out(sys, prog, out.as_bytes());
    }

    if cmd == SfdiskCmd::BackupPt {
        let Some(&dev) = parsed.operands.first() else {
            let msg = format!("{}: no disk device specified\n", String::from_utf8_lossy(prog));
            let _ = emit_stderr(sys, msg.as_bytes());
            return 1;
        };
        let Some((total, _pt)) = read_disk_info(sys, prog, dev, sector_size, filter_ref) else {
            return 1;
        };
        if no_act {
            return 0;
        }
        match write_pt_backup(sys, dev, backup_file.as_deref(), sector_size, total) {
            Ok(dest) => {
                if !quiet {
                    let msg = format!("Backup files:\n  {}\n", String::from_utf8_lossy(&dest));
                    let _ = emit_out(sys, prog, msg.as_bytes());
                }
                return 0;
            }
            Err(e) => {
                let _ = emit_stderr(sys, &format_error(prog, Some(e), b"backup failed"));
                return 1;
            }
        }
    }

    if cmd == SfdiskCmd::DiskId {
        let Some(&dev) = parsed.operands.first() else {
            return 1;
        };
        let Some((_total, pt)) = read_disk_info(sys, prog, dev, sector_size, filter_ref) else {
            return 1;
        };
        if let Some(&new_id) = parsed.operands.get(1) {
            if pt.scheme == b"dos" {
                let clean = new_id.strip_prefix(b"0x").or_else(|| new_id.strip_prefix(b"0X")).unwrap_or(new_id);
                let Some(val) = core::str::from_utf8(clean).ok().and_then(|s| u32::from_str_radix(s, 16).ok()) else {
                    let msg = format!("{}: invalid DOS disk identifier\n", String::from_utf8_lossy(prog));
                    let _ = emit_stderr(sys, msg.as_bytes());
                    return 1;
                };
                if !no_act {
                    let Ok(fd) = crate::safe_fs::open_block_or_image_verified(sys, dev, true, false).map(|v| v.fd) else {
                        return 1;
                    };
                    if crate::common::apply_device_lock(sys, fd, lock_mode).is_err() {
                        let _ = sys.close_fd(fd);
                        return 1;
                    }
                    let wr = pwrite_all_fd(sys, fd, 440, &val.to_le_bytes());
                    let sy = fsync_checked(sys, fd);
                    if wr.is_ok() && sy.is_ok() {
                        reread_pt_if_blkdev(sys, fd, no_reread || no_tell_kernel);
                    }
                    let cl = sys.close_fd(fd);
                    if wr.is_err() || sy.is_err() || cl.is_err() {
                        return 1;
                    }
                }
                return 0;
            } else if pt.scheme == b"gpt" {
                let Some(guid) = parse_gpt_guid(new_id) else {
                    let msg = format!("{}: invalid GPT disk GUID\n", String::from_utf8_lossy(prog));
                    let _ = emit_stderr(sys, msg.as_bytes());
                    return 1;
                };
                if !no_act {
                    let Ok(fd) = crate::safe_fs::open_block_or_image_verified(sys, dev, true, false).map(|v| v.fd) else {
                        return 1;
                    };
                    if crate::common::apply_device_lock(sys, fd, lock_mode).is_err() {
                        let _ = sys.close_fd(fd);
                        return 1;
                    }
                    let res = modify_gpt_table(sys, fd, sector_size, |hdr, _ents, _n, _esz| {
                        hdr[56..72].copy_from_slice(&guid);
                        Ok(())
                    });
                    if res.is_ok() {
                        reread_pt_if_blkdev(sys, fd, no_reread || no_tell_kernel);
                    }
                    let cl = sys.close_fd(fd);
                    if let Err(reason) = res {
                        let msg = format!("{}: {reason}\n", String::from_utf8_lossy(prog));
                        let _ = emit_stderr(sys, msg.as_bytes());
                        return 1;
                    }
                    if cl.is_err() {
                        return 1;
                    }
                }
                return 0;
            }
            let msg = format!(
                "{}: setting disk ID is not supported for '{}'\n",
                String::from_utf8_lossy(prog),
                String::from_utf8_lossy(pt.scheme)
            );
            let _ = emit_stderr(sys, msg.as_bytes());
            return 1;
        }
        let out = if pt.scheme == b"dos" {
            format!("0x{}\n", String::from_utf8_lossy(&pt.pt_uuid))
        } else if pt.scheme == b"gpt" {
            format!("{}\n", String::from_utf8_lossy(&pt.pt_uuid).to_ascii_uppercase())
        } else {
            format!("{}\n", String::from_utf8_lossy(&pt.pt_uuid))
        };
        return emit_out(sys, prog, out.as_bytes());
    }

    if matches!(cmd, SfdiskCmd::PartType | SfdiskCmd::PartLabel | SfdiskCmd::PartUuid | SfdiskCmd::PartAttrs) {
        let (Some(&dev), Some(&pno_b)) = (parsed.operands.first(), parsed.operands.get(1)) else {
            return 1;
        };
        let Some(pno) = core::str::from_utf8(pno_b).ok().and_then(|s| s.parse::<u32>().ok()).filter(|&n| n > 0) else {
            return 1;
        };
        let Some((_total, pt)) = read_disk_info(sys, prog, dev, sector_size, filter_ref) else {
            return 1;
        };
        if let Some(&new_val) = parsed.operands.get(2) {
            if pt.scheme == b"gpt" {
                let mut parsed_attrs = 0u64;
                let mut parsed_guid = [0u8; 16];
                let mut parsed_name: Vec<u16> = Vec::new();
                match cmd {
                    SfdiskCmd::PartAttrs => {
                        let new_s = core::str::from_utf8(new_val).unwrap_or("");
                        match parse_gpt_attrs(new_s) {
                            Ok(a) => parsed_attrs = a,
                            Err(msg) => {
                                let full = format!("{}: {msg}\n", String::from_utf8_lossy(prog));
                                let _ = emit_stderr(sys, full.as_bytes());
                                return 1;
                            }
                        }
                    }
                    SfdiskCmd::PartType => {
                        let Some(tg) = resolve_gpt_part_type_guid(new_val) else {
                            let msg = format!("{}: failed to parse GPT partition type\n", String::from_utf8_lossy(prog));
                            let _ = emit_stderr(sys, msg.as_bytes());
                            return 1;
                        };
                        parsed_guid = tg;
                    }
                    SfdiskCmd::PartUuid => {
                        let Some(ug) = parse_gpt_guid(new_val) else {
                            let msg = format!("{}: failed to parse GPT partition UUID\n", String::from_utf8_lossy(prog));
                            let _ = emit_stderr(sys, msg.as_bytes());
                            return 1;
                        };
                        parsed_guid = ug;
                    }
                    SfdiskCmd::PartLabel => {
                        let label_s = String::from_utf8_lossy(new_val);
                        parsed_name = encode_utf16_name(&label_s);
                    }
                    _ => {}
                }
                if !no_act {
                    let Ok(fd) = crate::safe_fs::open_block_or_image_verified(sys, dev, true, false).map(|v| v.fd) else {
                        return 1;
                    };
                    if crate::common::apply_device_lock(sys, fd, lock_mode).is_err() {
                        let _ = sys.close_fd(fd);
                        return 1;
                    }
                    let res = modify_gpt_table(sys, fd, sector_size, |_hdr, ents, num_ent, ent_sz| {
                        let idx = (pno as usize).saturating_sub(1);
                        if idx >= num_ent {
                            return Err("partition number out of range");
                        }
                        let off = idx * ent_sz;
                        if ents[off..off + 16].iter().all(|&b| b == 0) {
                            return Err("partition does not exist");
                        }
                        match cmd {
                            SfdiskCmd::PartAttrs => {
                                ents[off + 48..off + 56].copy_from_slice(&parsed_attrs.to_le_bytes());
                            }
                            SfdiskCmd::PartType => {
                                ents[off..off + 16].copy_from_slice(&parsed_guid);
                            }
                            SfdiskCmd::PartUuid => {
                                ents[off + 16..off + 32].copy_from_slice(&parsed_guid);
                            }
                            SfdiskCmd::PartLabel => {
                                ents[off + 56..off + 128].fill(0);
                                for (ni, &u) in parsed_name.iter().take(36).enumerate() {
                                    ents[off + 56 + ni * 2..off + 58 + ni * 2].copy_from_slice(&u.to_le_bytes());
                                }
                            }
                            _ => {}
                        }
                        Ok(())
                    });
                    if res.is_ok() {
                        reread_pt_if_blkdev(sys, fd, no_reread || no_tell_kernel);
                    }
                    let cl = sys.close_fd(fd);
                    if let Err(reason) = res {
                        let msg = format!("{}: {reason}\n", String::from_utf8_lossy(prog));
                        let _ = emit_stderr(sys, msg.as_bytes());
                        return 1;
                    }
                    if cl.is_err() {
                        return 1;
                    }
                }
                return 0;
            }
            if cmd == SfdiskCmd::PartType && pt.scheme == b"dos" && (1..=4).contains(&pno) {
                let s = core::str::from_utf8(new_val).unwrap_or("");
                let Some(ty) = parse_dos_type_byte(s) else {
                    let msg = format!("{}: failed to parse DOS partition type\n", String::from_utf8_lossy(prog));
                    let _ = emit_stderr(sys, msg.as_bytes());
                    return 1;
                };
                if !no_act {
                    let Ok(fd) = crate::safe_fs::open_block_or_image_verified(sys, dev, true, false).map(|v| v.fd) else {
                        return 1;
                    };
                    if crate::common::apply_device_lock(sys, fd, lock_mode).is_err() {
                        let _ = sys.close_fd(fd);
                        return 1;
                    }
                    let wr = pwrite_all_fd(sys, fd, 446 + ((pno as u64 - 1) * 16) + 4, &[ty]);
                    let sy = fsync_checked(sys, fd);
                    if wr.is_ok() && sy.is_ok() {
                        reread_pt_if_blkdev(sys, fd, no_reread || no_tell_kernel);
                    }
                    let cl = sys.close_fd(fd);
                    if wr.is_err() || sy.is_err() || cl.is_err() {
                        return 1;
                    }
                }
                return 0;
            }
            let msg = format!(
                "{}: operation not supported for '{}' partition table\n",
                String::from_utf8_lossy(prog),
                String::from_utf8_lossy(pt.scheme)
            );
            let _ = emit_stderr(sys, msg.as_bytes());
            return 1;
        }
        let Some(part) = pt.parts.iter().find(|p| p.nr == pno) else {
            return 1;
        };
        if cmd == SfdiskCmd::PartAttrs && pt.scheme == b"gpt" {
            let mask = part
                .flags
                .strip_prefix(b"0x")
                .and_then(|h| core::str::from_utf8(h).ok())
                .and_then(|s| u64::from_str_radix(s, 16).ok())
                .unwrap_or(0);
            let mut formatted = format_gpt_attrs(mask);
            formatted.push('\n');
            return emit_out(sys, prog, formatted.as_bytes());
        }
        let val = match cmd {
            SfdiskCmd::PartType => &part.part_type,
            SfdiskCmd::PartLabel => &part.name,
            SfdiskCmd::PartUuid => &part.uuid,
            SfdiskCmd::PartAttrs => &part.flags,
            _ => &part.part_type,
        };
        let mut out = val.clone();
        if pt.scheme == b"gpt" && matches!(cmd, SfdiskCmd::PartType | SfdiskCmd::PartUuid) {
            out.make_ascii_uppercase();
        }
        out.push(b'\n');
        return emit_out(sys, prog, &out);
    }

    if cmd == SfdiskCmd::Delete {
        let Some(&dev) = parsed.operands.first() else {
            return 1;
        };
        let Some((total_bytes, pt)) = read_disk_info(sys, prog, dev, sector_size, filter_ref) else {
            return 1;
        };
        let mut targets: Vec<u32> = Vec::new();
        if parsed.operands.len() > 1 {
            for a in &parsed.operands[1..] {
                let Some(nr) = core::str::from_utf8(a)
                    .ok()
                    .and_then(|s| s.parse::<u32>().ok())
                    .filter(|&v| v > 0)
                else {
                    let msg = format!("{}: invalid partition number\n", String::from_utf8_lossy(prog));
                    let _ = emit_stderr(sys, msg.as_bytes());
                    return 1;
                };
                targets.push(nr);
            }
        } else {
            targets = pt.parts.iter().map(|p| p.nr).collect();
        }
        if !no_act {
            if !force && crate::common::check_device_use(sys, dev).is_in_use() {
                let msg = format!(
                    "{}: {}: device is currently in use; use --force to override\n",
                    String::from_utf8_lossy(prog),
                    String::from_utf8_lossy(dev)
                );
                let _ = emit_stderr(sys, msg.as_bytes());
                return 1;
            }
            if do_backup {
                if let Err(e) = write_pt_backup(sys, dev, backup_file.as_deref(), sector_size, total_bytes) {
                    let _ = emit_stderr(sys, &format_error(prog, Some(e), b"backup failed"));
                    return 1;
                }
            }
            if pt.scheme == b"dos" {
                let Ok(fd) = crate::safe_fs::open_block_or_image_verified(sys, dev, true, false).map(|v| v.fd) else {
                    return 1;
                };
                if crate::common::apply_device_lock(sys, fd, lock_mode).is_err() {
                    let _ = sys.close_fd(fd);
                    return 1;
                }
                let zero = [0u8; 16];
                for nr in targets {
                    if !(1..=4).contains(&nr) {
                        let _ = sys.close_fd(fd);
                        let msg = format!("{}: DOS partition {nr} out of range\n", String::from_utf8_lossy(prog));
                        let _ = emit_stderr(sys, msg.as_bytes());
                        return 1;
                    }
                    if pwrite_all_fd(sys, fd, 446 + ((nr as u64 - 1) * 16), &zero).is_err() {
                        let _ = sys.close_fd(fd);
                        return 1;
                    }
                }
                if fsync_checked(sys, fd).is_err() {
                    let _ = sys.close_fd(fd);
                    return 1;
                }
                reread_pt_if_blkdev(sys, fd, no_reread || no_tell_kernel);
                if sys.close_fd(fd).is_err() {
                    return 1;
                }
            } else if pt.scheme == b"gpt" {
                let Ok(fd) = crate::safe_fs::open_block_or_image_verified(sys, dev, true, false).map(|v| v.fd) else {
                    return 1;
                };
                if crate::common::apply_device_lock(sys, fd, lock_mode).is_err() {
                    let _ = sys.close_fd(fd);
                    return 1;
                }
                let res = modify_gpt_table(sys, fd, sector_size, |_hdr, ents, num_ent, ent_sz| {
                    for &nr in &targets {
                        let idx = (nr as usize).saturating_sub(1);
                        if idx >= num_ent {
                            return Err("GPT partition number out of range");
                        }
                        let off = idx * ent_sz;
                        ents[off..off + ent_sz].fill(0);
                    }
                    Ok(())
                });
                if res.is_ok() {
                    reread_pt_if_blkdev(sys, fd, no_reread || no_tell_kernel);
                }
                let cl = sys.close_fd(fd);
                if let Err(reason) = res {
                    let msg = format!("{}: {reason}\n", String::from_utf8_lossy(prog));
                    let _ = emit_stderr(sys, msg.as_bytes());
                    return 1;
                }
                if cl.is_err() {
                    return 1;
                }
            } else {
                let msg = format!(
                    "{}: --delete is not supported for '{}'\n",
                    String::from_utf8_lossy(prog),
                    String::from_utf8_lossy(pt.scheme)
                );
                let _ = emit_stderr(sys, msg.as_bytes());
                return 1;
            }
        }
        return 0;
    }

    if cmd == SfdiskCmd::Activate {
        let Some(&dev) = parsed.operands.first() else {
            return 1;
        };
        let Some((_total, pt)) = read_disk_info(sys, prog, dev, sector_size, filter_ref) else {
            return 1;
        };
        let dev_s = String::from_utf8_lossy(dev);
        if parsed.operands.len() == 1 {
            let mut out = String::new();
            for p in &pt.parts {
                let is_boot = if pt.scheme == b"dos" {
                    p.flags
                        .strip_prefix(b"0x")
                        .and_then(|h| core::str::from_utf8(h).ok())
                        .and_then(|s| u8::from_str_radix(s, 16).ok())
                        .is_some_and(mbr_part_bootable)
                } else {
                    p.flags
                        .strip_prefix(b"0x")
                        .and_then(|h| core::str::from_utf8(h).ok())
                        .and_then(|s| u64::from_str_radix(s, 16).ok())
                        .is_some_and(|m| (m & (1u64 << 2)) != 0)
                };
                if is_boot {
                    out.push_str(&format!(
                        "{} : start={:>10}, size={:>10}, type={}, bootable\n",
                        fdisk_partname(&dev_s, p.nr),
                        p.start_sec,
                        p.nr_sectors,
                        String::from_utf8_lossy(&p.part_type)
                    ));
                }
            }
            return emit_out(sys, prog, out.as_bytes());
        }
        let mut active_set: Vec<u32> = Vec::new();
        if !(parsed.operands.len() == 2 && parsed.operands[1] == b"-") {
            for a in &parsed.operands[1..] {
                let Some(nr) = core::str::from_utf8(a)
                    .ok()
                    .and_then(|s| s.parse::<u32>().ok())
                    .filter(|&v| v > 0)
                else {
                    let msg = format!("{}: invalid partition number\n", String::from_utf8_lossy(prog));
                    let _ = emit_stderr(sys, msg.as_bytes());
                    return 1;
                };
                if !pt.parts.iter().any(|p| p.nr == nr) {
                    let msg = format!("{}: partition {nr} does not exist\n", String::from_utf8_lossy(prog));
                    let _ = emit_stderr(sys, msg.as_bytes());
                    return 1;
                }
                active_set.push(nr);
            }
        }
        if !no_act {
            let Ok(fd) = crate::safe_fs::open_block_or_image_verified(sys, dev, true, false).map(|v| v.fd) else {
                return 1;
            };
            if crate::common::apply_device_lock(sys, fd, lock_mode).is_err() {
                let _ = sys.close_fd(fd);
                return 1;
            }
            if pt.scheme == b"dos" {
                let mut mbr = [0u8; 512];
                if read_fd_slice(sys, fd, 0, &mut mbr) < 512 || mbr[510] != 0x55 || mbr[511] != 0xaa {
                    let _ = sys.close_fd(fd);
                    return 1;
                }
                for slot in 0..4usize {
                    let off = 446 + slot * 16;
                    let nr = (slot + 1) as u32;
                    mbr[off] = if active_set.contains(&nr) { 0x80 } else { 0x00 };
                }
                let wr = pwrite_all_fd(sys, fd, 0, &mbr);
                let sy = fsync_checked(sys, fd);
                if wr.is_ok() && sy.is_ok() {
                    reread_pt_if_blkdev(sys, fd, no_reread || no_tell_kernel);
                }
                let cl = sys.close_fd(fd);
                if wr.is_err() || sy.is_err() || cl.is_err() {
                    return 1;
                }
            } else if pt.scheme == b"gpt" {
                let res = modify_gpt_table(sys, fd, sector_size, |_hdr, ents, num_ent, ent_sz| {
                    for i in 0..num_ent {
                        let off = i * ent_sz;
                        if ents[off..off + 16].iter().all(|&b| b == 0) {
                            continue;
                        }
                        let mut attrs = u64::from_le_bytes(
                            ents[off + 48..off + 56].try_into().unwrap_or([0; 8]),
                        );
                        if active_set.contains(&((i + 1) as u32)) {
                            attrs |= 1u64 << 2;
                        } else {
                            attrs &= !(1u64 << 2);
                        }
                        ents[off + 48..off + 56].copy_from_slice(&attrs.to_le_bytes());
                    }
                    Ok(())
                });
                if res.is_ok() {
                    reread_pt_if_blkdev(sys, fd, no_reread || no_tell_kernel);
                }
                let cl = sys.close_fd(fd);
                if res.is_err() || cl.is_err() {
                    return 1;
                }
            } else {
                let _ = sys.close_fd(fd);
                return 1;
            }
        }
        return 0;
    }

    if cmd == SfdiskCmd::Reorder {
        let Some(&dev) = parsed.operands.first() else {
            return 1;
        };
        let Some((total_bytes, pt)) = read_disk_info(sys, prog, dev, sector_size, filter_ref) else {
            return 1;
        };
        if !no_act {
            if !force && crate::common::check_device_use(sys, dev).is_in_use() {
                let msg = format!(
                    "{}: {}: device is currently in use; use --force to override\n",
                    String::from_utf8_lossy(prog),
                    String::from_utf8_lossy(dev)
                );
                let _ = emit_stderr(sys, msg.as_bytes());
                return 1;
            }
            if do_backup {
                if let Err(e) = write_pt_backup(sys, dev, backup_file.as_deref(), sector_size, total_bytes) {
                    let _ = emit_stderr(sys, &format_error(prog, Some(e), b"backup failed"));
                    return 1;
                }
            }
            let Ok(fd) = crate::safe_fs::open_block_or_image_verified(sys, dev, true, false).map(|v| v.fd) else {
                return 1;
            };
            if crate::common::apply_device_lock(sys, fd, lock_mode).is_err() {
                let _ = sys.close_fd(fd);
                return 1;
            }
            if pt.scheme == b"dos" {
                let mut mbr = [0u8; 512];
                if read_fd_slice(sys, fd, 0, &mut mbr) < 512 || mbr[510] != 0x55 || mbr[511] != 0xaa {
                    let _ = sys.close_fd(fd);
                    return 1;
                }
                let mut used: Vec<(u32, [u8; 16])> = Vec::new();
                for slot in 0..4usize {
                    let off = 446 + slot * 16;
                    let mut e = [0u8; 16];
                    e.copy_from_slice(&mbr[off..off + 16]);
                    let sz = u32::from_le_bytes([e[12], e[13], e[14], e[15]]);
                    if e[4] != 0 || sz != 0 {
                        let st = u32::from_le_bytes([e[8], e[9], e[10], e[11]]);
                        used.push((st, e));
                    }
                }
                used.sort_by_key(|&(st, _)| st);
                for slot in 0..4usize {
                    let off = 446 + slot * 16;
                    if let Some(&(_, e)) = used.get(slot) {
                        mbr[off..off + 16].copy_from_slice(&e);
                    } else {
                        mbr[off..off + 16].fill(0);
                    }
                }
                let wr = pwrite_all_fd(sys, fd, 0, &mbr);
                let sy = fsync_checked(sys, fd);
                if wr.is_ok() && sy.is_ok() {
                    reread_pt_if_blkdev(sys, fd, no_reread || no_tell_kernel);
                }
                let cl = sys.close_fd(fd);
                if wr.is_err() || sy.is_err() || cl.is_err() {
                    return 1;
                }
            } else if pt.scheme == b"gpt" {
                let res = modify_gpt_table(sys, fd, sector_size, |_hdr, ents, num_ent, ent_sz| {
                    let mut used: Vec<(u64, Vec<u8>)> = Vec::new();
                    for i in 0..num_ent {
                        let off = i * ent_sz;
                        if ents[off..off + 16].iter().all(|&b| b == 0) {
                            continue;
                        }
                        let st = u64::from_le_bytes(
                            ents[off + 32..off + 40].try_into().unwrap_or([0; 8]),
                        );
                        used.push((st, ents[off..off + ent_sz].to_vec()));
                    }
                    used.sort_by_key(|(st, _)| *st);
                    ents.fill(0);
                    for (idx, (_, raw)) in used.into_iter().enumerate() {
                        let off = idx * ent_sz;
                        ents[off..off + ent_sz].copy_from_slice(&raw);
                    }
                    Ok(())
                });
                if res.is_ok() {
                    reread_pt_if_blkdev(sys, fd, no_reread || no_tell_kernel);
                }
                let cl = sys.close_fd(fd);
                if res.is_err() || cl.is_err() {
                    return 1;
                }
            } else {
                let _ = sys.close_fd(fd);
                return 1;
            }
        }
        return 0;
    }

    if cmd == SfdiskCmd::DiscardFree {
        let Some(&dev) = parsed.operands.first() else {
            return 1;
        };
        let Some((total_bytes, pt)) = read_disk_info(sys, prog, dev, sector_size, filter_ref) else {
            return 1;
        };
        let total_sectors = total_bytes / sector_size;
        let (usable_start, usable_end_excl) = if pt.scheme == b"gpt" {
            if let Some((_g, fu, lu, _parts)) = load_existing_gpt_table(sys, dev, sector_size) {
                (fu, lu.saturating_add(1).min(total_sectors))
            } else {
                let min_f = 2u64.saturating_add(gpt_entry_array_sectors(sector_size));
                (min_f, total_sectors.saturating_sub(min_f.saturating_sub(1)))
            }
        } else {
            (2048u64.min(total_sectors), total_sectors)
        };
        let mut sorted: Vec<(u64, u64)> = pt
            .parts
            .iter()
            .map(|p| (p.start_sec, p.start_sec.saturating_add(p.nr_sectors)))
            .collect();
        sorted.sort_unstable();
        let mut gaps: Vec<(u64, u64)> = Vec::new();
        let mut cur = usable_start;
        for (st, en) in sorted {
            if st > cur && cur < usable_end_excl {
                let gap_end = st.min(usable_end_excl);
                if gap_end > cur {
                    gaps.push((cur, gap_end));
                }
            }
            cur = cur.max(en);
        }
        if cur < usable_end_excl {
            gaps.push((cur, usable_end_excl));
        }
        if no_act {
            if !quiet {
                let mut out = String::new();
                for (gs, ge) in gaps {
                    out.push_str(&format!(
                        "Discarding sectors {gs}..{} ({} bytes)\n",
                        ge - 1,
                        (ge - gs).saturating_mul(sector_size)
                    ));
                }
                return emit_out(sys, prog, out.as_bytes());
            }
            return 0;
        }
        let Ok(fd) = crate::safe_fs::open_block_or_image_verified(sys, dev, true, false).map(|v| v.fd) else {
            return 1;
        };
        if crate::common::apply_device_lock(sys, fd, lock_mode).is_err() {
            let _ = sys.close_fd(fd);
            return 1;
        }
        for (gs, ge) in gaps {
            let off_b = gs.saturating_mul(sector_size);
            let len_b = (ge - gs).saturating_mul(sector_size);
            if len_b == 0 {
                continue;
            }
            if let Err(e) = sys.blkdev_discard_range(fd, 0, off_b, len_b) {
                let _ = sys.close_fd(fd);
                let _ = emit_stderr(sys, &format_error(prog, Some(e), b"BLKDISCARD ioctl failed"));
                return 1;
            }
        }
        if sys.close_fd(fd).is_err() {
            return 1;
        }
        return 0;
    }

    if cmd == SfdiskCmd::Relocate {
        let Some(&dev) = parsed.operands.first() else {
            return 1;
        };
        let oper = relocate_oper.as_deref().unwrap_or(b"");
        if oper != b"gpt-bak-std" && oper != b"gpt-bak-mini" {
            let msg = format!(
                "{}: unsupported relocation operation '{}'\n",
                String::from_utf8_lossy(prog),
                String::from_utf8_lossy(oper)
            );
            let _ = emit_stderr(sys, msg.as_bytes());
            return 1;
        }
        let Some((total_bytes, pt)) = read_disk_info(sys, prog, dev, sector_size, filter_ref) else {
            return 1;
        };
        if pt.scheme != b"gpt" {
            let msg = format!("{}: relocation is only supported on GPT labels\n", String::from_utf8_lossy(prog));
            let _ = emit_stderr(sys, msg.as_bytes());
            return 1;
        }
        let total_sectors = total_bytes / sector_size;
        if no_act {
            return 0;
        }
        let Ok(fd) = crate::safe_fs::open_block_or_image_verified(sys, dev, true, false).map(|v| v.fd) else {
            return 1;
        };
        if crate::common::apply_device_lock(sys, fd, lock_mode).is_err() {
            let _ = sys.close_fd(fd);
            return 1;
        }
        let mut pri_hdr = vec![0u8; sector_size.max(512) as usize];
        if read_fd_slice(sys, fd, sector_size, &mut pri_hdr) < 92 || &pri_hdr[0..8] != b"EFI PART" {
            let _ = sys.close_fd(fd);
            return 1;
        }
        let hdr_sz = (u32::from_le_bytes([pri_hdr[12], pri_hdr[13], pri_hdr[14], pri_hdr[15]]) as usize)
            .clamp(92, pri_hdr.len());
        let old_alt_lba = u64::from_le_bytes(pri_hdr[32..40].try_into().unwrap_or([0; 8]));
        let first_u = u64::from_le_bytes(pri_hdr[40..48].try_into().unwrap_or([0; 8]));
        let pri_ent_lba = u64::from_le_bytes(pri_hdr[72..80].try_into().unwrap_or([0; 8]));
        let num_ent = u32::from_le_bytes([pri_hdr[80], pri_hdr[81], pri_hdr[82], pri_hdr[83]]) as usize;
        let ent_sz = u32::from_le_bytes([pri_hdr[84], pri_hdr[85], pri_hdr[86], pri_hdr[87]]) as usize;
        if ent_sz < 128 || ent_sz > 512 || num_ent == 0 || num_ent > 1024 {
            let _ = sys.close_fd(fd);
            return 1;
        }
        let arr_len = num_ent * ent_sz;
        let ent_secs = (arr_len as u64).div_ceil(sector_size);
        let mut ents = vec![0u8; arr_len];
        if read_fd_slice(sys, fd, pri_ent_lba.saturating_mul(sector_size), &mut ents) < arr_len {
            let _ = sys.close_fd(fd);
            return 1;
        }
        let mut max_part_end = first_u.saturating_sub(1);
        for i in 0..num_ent {
            let off = i * ent_sz;
            if ents[off..off + 16].iter().all(|&b| b == 0) {
                continue;
            }
            let end = u64::from_le_bytes(ents[off + 40..off + 48].try_into().unwrap_or([0; 8]));
            if end > max_part_end {
                max_part_end = end;
            }
        }
        let (new_bak_ent_lba, new_bak_hdr_lba, new_last_usable) = if oper == b"gpt-bak-std" {
            let bh = total_sectors.saturating_sub(1);
            let be = bh.saturating_sub(ent_secs);
            let lu = be.saturating_sub(1);
            (be, bh, lu)
        } else {
            let be = max_part_end.saturating_add(1).max(first_u);
            let bh = be.saturating_add(ent_secs);
            if bh >= total_sectors {
                let _ = sys.close_fd(fd);
                return 1;
            }
            let lu = be.saturating_sub(1);
            (be, bh, lu)
        };
        if new_last_usable < max_part_end || new_bak_hdr_lba >= total_sectors {
            let _ = sys.close_fd(fd);
            let msg = format!("{}: cannot relocate GPT backup header: insufficient space\n", String::from_utf8_lossy(prog));
            let _ = emit_stderr(sys, msg.as_bytes());
            return 1;
        }
        let ents_crc = crc32b_ieee(&ents);
        pri_hdr[32..40].copy_from_slice(&new_bak_hdr_lba.to_le_bytes());
        pri_hdr[48..56].copy_from_slice(&new_last_usable.to_le_bytes());
        pri_hdr[88..92].copy_from_slice(&ents_crc.to_le_bytes());
        pri_hdr[16..20].fill(0);
        let pri_crc = crc32b_ieee(&pri_hdr[..hdr_sz]);
        pri_hdr[16..20].copy_from_slice(&pri_crc.to_le_bytes());

        let mut bak_hdr = pri_hdr.clone();
        bak_hdr[24..32].copy_from_slice(&new_bak_hdr_lba.to_le_bytes());
        bak_hdr[32..40].copy_from_slice(&1u64.to_le_bytes());
        bak_hdr[72..80].copy_from_slice(&new_bak_ent_lba.to_le_bytes());
        bak_hdr[16..20].fill(0);
        let bak_crc = crc32b_ieee(&bak_hdr[..hdr_sz]);
        bak_hdr[16..20].copy_from_slice(&bak_crc.to_le_bytes());

        let mut ok = pwrite_all_fd(sys, fd, new_bak_ent_lba.saturating_mul(sector_size), &ents).is_ok()
            && pwrite_all_fd(sys, fd, new_bak_hdr_lba.saturating_mul(sector_size), &bak_hdr).is_ok()
            && pwrite_all_fd(sys, fd, sector_size, &pri_hdr).is_ok();
        if ok && old_alt_lba != new_bak_hdr_lba && old_alt_lba > 1 && old_alt_lba < total_sectors {
            let zeros = [0u8; 8];
            let _ = pwrite_all_fd(sys, fd, old_alt_lba.saturating_mul(sector_size), &zeros);
        }
        if ok {
            ok = fsync_checked(sys, fd).is_ok();
        }
        if ok {
            reread_pt_if_blkdev(sys, fd, no_reread || no_tell_kernel);
        }
        let cl = sys.close_fd(fd);
        if !ok || cl.is_err() {
            return 1;
        }
        return 0;
    }

    if cmd == SfdiskCmd::Default {
        let Some(&dev) = parsed.operands.first() else {
            return 0;
        };
        let dev_s = String::from_utf8_lossy(dev).into_owned();
        let Some((total_bytes, existing_pt)) = read_disk_opt(sys, prog, dev, sector_size, filter_ref) else {
            return 1;
        };
        let mut stdin_buf = Vec::new();
        let mut tmp = [0u8; 4096];
        loop {
            match sys.read_stdin(&mut tmp) {
                Ok(0) | Err(_) => break,
                Ok(n) => stdin_buf.extend_from_slice(&tmp[..n]),
            }
        }
        let script = String::from_utf8_lossy(&stdin_buf).into_owned();

        let in_use = crate::common::check_device_use(sys, dev).is_in_use();
        let mut out = String::new();
        if !no_act && !no_reread {
            if in_use {
                if !quiet {
                    out.push_str("Checking that no-one is using this disk right now ... FAILED\n\n");
                }
                if !force {
                    let msg = format!(
                        "{}: {}: This disk is currently in use - repartitioning is probably a bad idea. Use --force to override.\n",
                        String::from_utf8_lossy(prog),
                        dev_s
                    );
                    let _ = emit_stderr(sys, msg.as_bytes());
                    return 1;
                }
            } else if !quiet {
                out.push_str("Checking that no-one is using this disk right now ... OK\n\n");
            }
        }
        if !quiet {
            out.push_str(&render_disk_header(&dev_s, total_bytes, sector_size));
            if let Some(ref pt) = existing_pt {
                out.push_str(&render_disklabel_section(&dev_s, sector_size, pt));
            }
            out.push('\n');
        }

        let total_sectors = total_bytes / sector_size;
        let ent_arr_sectors = gpt_entry_array_sectors(sector_size);
        let min_first_usable = 2u64.saturating_add(ent_arr_sectors);
        let mut label_name = String::from(
            existing_pt
                .as_ref()
                .map(|p| core::str::from_utf8(p.scheme).unwrap_or("dos"))
                .unwrap_or("dos"),
        );
        let mut disk_guid: Option<[u8; 16]> = None;
        let mut first_usable = min_first_usable;
        let mut last_usable = total_sectors.saturating_sub(min_first_usable);
        let mut grain = if total_sectors > 2048 { 2048u64 } else { 1u64 };
        let mut created = false;
        let mut force_empty_label = false;
        let mut gpt_parts: Vec<PendingGptPart> = Vec::new();
        let mut dos_types: Vec<(u8, bool)> = Vec::new();
        let mut dos_disk_id: Option<u32> = None;
        let mut cursor = 0u64;
        let mut modified_ranges: Vec<(u64, u64)> = Vec::new();
        let modifying_existing = append_mode || partno_opt.is_some();

        if modifying_existing {
            let Some(ref pt) = existing_pt else {
                let msg = format!(
                    "{}: {}: does not contain a recognized partition table\n",
                    String::from_utf8_lossy(prog),
                    dev_s
                );
                let _ = emit_stderr(sys, msg.as_bytes());
                return 1;
            };
            if pt.scheme == b"gpt" {
                let Some((dg, fu, lu, existing)) = load_existing_gpt_table(sys, dev, sector_size) else {
                    let msg = format!("{}: failed to read existing GPT table\n", String::from_utf8_lossy(prog));
                    let _ = emit_stderr(sys, msg.as_bytes());
                    return 1;
                };
                label_name = String::from("gpt");
                disk_guid = Some(dg);
                first_usable = fu;
                last_usable = lu;
                cursor = existing
                    .iter()
                    .map(|p| p.start.saturating_add(p.size))
                    .max()
                    .unwrap_or_else(|| ((first_usable + grain - 1) / grain) * grain);
                for p in existing {
                    gpt_parts.push(p);
                    dos_types.push((0x83, false));
                }
                created = true;
            } else if pt.scheme == b"dos" {
                let Some((did, existing)) = load_existing_dos_table(sys, dev) else {
                    let msg = format!("{}: failed to read existing DOS table\n", String::from_utf8_lossy(prog));
                    let _ = emit_stderr(sys, msg.as_bytes());
                    return 1;
                };
                label_name = String::from("dos");
                dos_disk_id = Some(did);
                cursor = existing
                    .iter()
                    .map(|(p, _, _)| p.start.saturating_add(p.size))
                    .max()
                    .unwrap_or_else(|| ((2048u64 + grain - 1) / grain) * grain);
                for (p, ty, boot) in existing {
                    gpt_parts.push(p);
                    dos_types.push((ty, boot));
                }
                created = true;
            } else {
                let msg = format!(
                    "{}: --append / --partno is not supported for '{}'\n",
                    String::from_utf8_lossy(prog),
                    String::from_utf8_lossy(pt.scheme)
                );
                let _ = emit_stderr(sys, msg.as_bytes());
                return 1;
            }
            if let Some(target_nr) = partno_opt {
                if !gpt_parts.iter().any(|p| p.nr == target_nr) {
                    let msg = format!(
                        "{}: partition {target_nr} does not exist\n",
                        String::from_utf8_lossy(prog)
                    );
                    let _ = emit_stderr(sys, msg.as_bytes());
                    return 1;
                }
            }
        }

        if !quiet {
            out.push_str(">>> ");
        }

        for raw_line in script.lines() {
            let clean = strip_unquoted_comment(raw_line).trim();
            if clean.is_empty() {
                continue;
            }
            if !modifying_existing {
                if let Some((k, v)) = clean.split_once(':') {
                    let kt = k.trim();
                    let vt = v.trim();
                    let is_hdr = !kt.is_empty()
                        && kt.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
                    if is_hdr {
                        if kt == "label" {
                            label_name = vt.to_ascii_lowercase();
                            force_empty_label = true;
                        } else if kt == "label-id" {
                            disk_guid = parse_gpt_guid(vt.as_bytes());
                            let hex_s = vt.strip_prefix("0x").or_else(|| vt.strip_prefix("0X")).unwrap_or(vt);
                            if let Ok(id) = u32::from_str_radix(hex_s, 16) {
                                dos_disk_id = Some(id);
                            }
                        } else if kt == "first-lba" {
                            if let Ok(v) = vt.parse::<u64>() {
                                first_usable = v;
                            }
                        } else if kt == "last-lba" {
                            if let Ok(v) = vt.parse::<u64>() {
                                last_usable = v;
                            }
                        } else if kt == "grain" {
                            if let Ok(v) = vt.parse::<u64>() {
                                if v > 0 {
                                    grain = v;
                                }
                            }
                        }
                        if !quiet {
                            out.push_str("Script header accepted.\n>>> ");
                        }
                        continue;
                    }
                }
            }

            if !created {
                created = true;
                if label_name == "gpt" {
                    let g = disk_guid.unwrap_or_else(|| pseudo_guid_from_seed(total_bytes ^ 0x5242_4750));
                    disk_guid = Some(g);
                    cursor = ((first_usable + grain - 1) / grain) * grain;
                    if !quiet {
                        let gstr = String::from_utf8_lossy(&format_gpt_guid_upper(&g)).into_owned();
                        out.push_str(&format!("Created a new GPT disklabel (GUID: {gstr}).\n"));
                        out.push_str(&format!("{}: ", fdisk_partname(&dev_s, 1)));
                    }
                } else {
                    cursor = ((2048u64 + grain - 1) / grain) * grain;
                    if !quiet {
                        out.push_str("Created a new DOS disklabel.\n");
                        out.push_str(&format!("{}: ", fdisk_partname(&dev_s, 1)));
                    }
                }
            }

            let rhs = if let Some((_, after)) = clean.split_once(':') {
                after.trim()
            } else {
                clean
            };

            let mut p_start: Option<u64> = None;
            let mut p_size: Option<u64> = None;
            let mut p_size_max = false;
            let mut p_type_guid_opt: Option<[u8; 16]> = None;
            let mut p_dos_type_opt: Option<u8> = None;
            let mut p_bootable_opt: Option<bool> = None;
            let mut p_uuid: Option<[u8; 16]> = None;
            let mut p_attrs_opt: Option<u64> = None;
            let mut p_name_opt: Option<Vec<u16>> = None;
            let mut pos_idx = 0usize;

            for raw_f in split_csv_quoted(rhs) {
                let f = raw_f.trim();
                if f.is_empty() {
                    pos_idx += 1;
                    continue;
                }
                if f.eq_ignore_ascii_case("bootable") || f == "*" {
                    p_bootable_opt = Some(true);
                    continue;
                }
                if let Some((k, v)) = f.split_once('=') {
                    let kt = k.trim();
                    let vt = strip_quotes(v);
                    if kt.eq_ignore_ascii_case("start") {
                        p_start = parse_script_sectors(prog, vt, sector_size);
                    } else if kt.eq_ignore_ascii_case("size") {
                        if vt == "+" {
                            p_size_max = true;
                        } else {
                            p_size = parse_script_sectors(prog, vt, sector_size);
                        }
                    } else if kt.eq_ignore_ascii_case("type") || kt.eq_ignore_ascii_case("id") {
                        if let Some(tg) = resolve_gpt_part_type_guid(vt.as_bytes()) {
                            p_type_guid_opt = Some(tg);
                        }
                        if let Some(dt) = parse_dos_type_byte(vt) {
                            p_dos_type_opt = Some(dt);
                        }
                    } else if kt.eq_ignore_ascii_case("uuid") {
                        p_uuid = parse_gpt_guid(vt.as_bytes());
                    } else if kt.eq_ignore_ascii_case("name") {
                        p_name_opt = Some(encode_utf16_name(vt));
                    } else if kt.eq_ignore_ascii_case("attrs") {
                        match parse_gpt_attrs(vt) {
                            Ok(a) => p_attrs_opt = Some(a),
                            Err(msg) => {
                                let full = format!("{}: {msg}\n", String::from_utf8_lossy(prog));
                                let _ = emit_stderr(sys, full.as_bytes());
                                return 1;
                            }
                        }
                    }
                } else {
                    let vt = strip_quotes(f);
                    if pos_idx == 0 && vt != "-" {
                        p_start = parse_script_sectors(prog, vt, sector_size);
                    } else if pos_idx == 1 && vt != "-" {
                        if vt == "+" {
                            p_size_max = true;
                        } else {
                            p_size = parse_script_sectors(prog, vt, sector_size);
                        }
                    } else if pos_idx == 2 && vt != "-" {
                        if let Some(tg) = resolve_gpt_part_type_guid(vt.as_bytes()) {
                            p_type_guid_opt = Some(tg);
                        }
                        if let Some(dt) = parse_dos_type_byte(vt) {
                            p_dos_type_opt = Some(dt);
                        }
                    }
                    pos_idx += 1;
                }
            }

            let aligned_last = if label_name == "gpt" {
                ((last_usable + 1) / grain) * grain
            } else {
                total_sectors
            };

            if let Some(target_nr) = partno_opt {
                if let Some(pos) = gpt_parts.iter().position(|p| p.nr == target_nr) {
                    let new_start = p_start.unwrap_or(gpt_parts[pos].start);
                    let upper_bound = gpt_parts
                        .iter()
                        .filter(|p| p.nr != target_nr && p.start > new_start)
                        .map(|p| p.start)
                        .min()
                        .unwrap_or(aligned_last);
                    let new_size = if p_size_max {
                        upper_bound.saturating_sub(new_start)
                    } else {
                        p_size.unwrap_or(gpt_parts[pos].size)
                    };
                    gpt_parts[pos].start = new_start;
                    gpt_parts[pos].size = new_size;
                    if let Some(tg) = p_type_guid_opt {
                        gpt_parts[pos].type_guid = tg;
                    }
                    if let Some(ug) = p_uuid {
                        gpt_parts[pos].part_guid = ug;
                    }
                    if let Some(a) = p_attrs_opt {
                        gpt_parts[pos].attrs = a;
                    }
                    if let Some(nm) = p_name_opt {
                        gpt_parts[pos].name = nm;
                    }
                    if let Some(dt) = p_dos_type_opt {
                        dos_types[pos].0 = dt;
                    }
                    if let Some(bt) = p_bootable_opt {
                        dos_types[pos].1 = bt;
                    }
                    modified_ranges.push((new_start, new_size));
                }
                break;
            }

            let start = p_start.unwrap_or_else(|| ((cursor + grain - 1) / grain) * grain);
            let size = if p_size_max {
                aligned_last.saturating_sub(start)
            } else {
                p_size.unwrap_or_else(|| aligned_last.saturating_sub(start))
            };
            let max_slots = if label_name == "gpt" { 128u32 } else { 4u32 };
            let nr = if append_mode {
                match (1..=max_slots).find(|cand| !gpt_parts.iter().any(|p| p.nr == *cand)) {
                    Some(slot) => slot,
                    None => {
                        let msg = format!("{}: no free partition slots available\n", String::from_utf8_lossy(prog));
                        let _ = emit_stderr(sys, msg.as_bytes());
                        return 1;
                    }
                }
            } else {
                (gpt_parts.len() as u32) + 1
            };
            let p_type_guid = p_type_guid_opt
                .unwrap_or_else(|| parse_gpt_guid(b"0FC63DAF-8483-4772-8E79-3D69D8477DE4").unwrap_or([0; 16]));
            let p_dos_type = p_dos_type_opt.unwrap_or(0x83);
            let p_bootable = p_bootable_opt.unwrap_or(false);
            let p_attrs = p_attrs_opt.unwrap_or(0);
            let p_name = p_name_opt.unwrap_or_default();
            let part_guid = p_uuid.unwrap_or_else(|| pseudo_guid_from_seed(total_bytes ^ u64::from(nr) ^ start));
            let tguid_str = format_gpt_guid_upper(&p_type_guid);
            let tname = String::from_utf8_lossy(gpt_part_type_name(&tguid_str)).into_owned();
            let hsz = String::from_utf8_lossy(&ul_size_to_human(
                size.saturating_mul(sector_size),
                true,
                true,
                true,
            ))
            .into_owned();

            gpt_parts.push(PendingGptPart {
                nr,
                start,
                size,
                type_guid: p_type_guid,
                part_guid,
                attrs: p_attrs,
                name: p_name,
            });
            dos_types.push((p_dos_type, p_bootable));
            modified_ranges.push((start, size));
            cursor = start.saturating_add(size);

            if !quiet {
                out.push_str(&format!(
                    "Created a new partition {nr} of type '{tname}' and of size {hsz}.\n"
                ));
                out.push_str(&format!("{}: ", fdisk_partname(&dev_s, nr + 1)));
            }
        }

        if (created || force_empty_label) && label_name == "gpt" {
            let max_last_usable = total_sectors.saturating_sub(min_first_usable);
            if first_usable < min_first_usable || last_usable > max_last_usable {
                let msg = format!(
                    "{}: invalid GPT usable LBA range ({first_usable}..={last_usable})\n",
                    String::from_utf8_lossy(prog)
                );
                let _ = emit_stderr(sys, msg.as_bytes());
                return 1;
            }
            if let Err(reason) = validate_gpt_parts(&gpt_parts, first_usable, last_usable) {
                let msg = format!("{}: {reason}\n", String::from_utf8_lossy(prog));
                let _ = emit_stderr(sys, msg.as_bytes());
                return 1;
            }
            let g = disk_guid.unwrap_or_else(|| pseudo_guid_from_seed(total_bytes ^ 0x5242_4750));
            if !quiet {
                out.push_str("Done.\n");
            }
            if !no_act {
                if do_backup {
                    if let Err(e) = write_pt_backup(sys, dev, backup_file.as_deref(), sector_size, total_bytes) {
                        let _ = emit_stderr(sys, &format_error(prog, Some(e), b"backup failed"));
                        return 1;
                    }
                }
                let Ok(fd) = crate::safe_fs::open_block_or_image_verified(sys, dev, true, false).map(|v| v.fd) else {
                    let mut err_ctx = b"cannot open ".to_vec();
                    err_ctx.extend_from_slice(dev);
                    let _ = emit_stderr(sys, &format_error(prog, Some(13), &err_ctx));
                    return 1;
                };
                if let Err(e) = crate::common::apply_device_lock(sys, fd, lock_mode) {
                    let _ = sys.close_fd(fd);
                    let mut err_ctx = b"cannot lock ".to_vec();
                    err_ctx.extend_from_slice(dev);
                    let _ = emit_stderr(sys, &format_error(prog, Some(e), &err_ctx));
                    return 1;
                }
                if !modifying_existing && wipe_mode == SfdiskWipeMode::Always {
                    if wipe_range_signatures(sys, fd, 0, total_bytes, sector_size, true).is_err() {
                        let _ = sys.close_fd(fd);
                        return 1;
                    }
                }
                let mut ok = write_gpt_image(sys, fd, total_bytes, sector_size, g, first_usable, last_usable, &gpt_parts);
                if ok && wipe_parts_mode == SfdiskWipeMode::Always {
                    for &(ps, psz) in &modified_ranges {
                        if wipe_range_signatures(
                            sys,
                            fd,
                            ps.saturating_mul(sector_size),
                            psz.saturating_mul(sector_size),
                            sector_size,
                            true,
                        )
                        .is_err()
                        {
                            ok = false;
                            break;
                        }
                    }
                    if ok {
                        ok = fsync_checked(sys, fd).is_ok();
                    }
                }
                if ok {
                    reread_pt_if_blkdev(sys, fd, no_reread || no_tell_kernel);
                }
                let cl = sys.close_fd(fd);
                if !ok || cl.is_err() {
                    let msg = format!(
                        "{}: failed to write GPT partition table\n",
                        String::from_utf8_lossy(prog)
                    );
                    let _ = emit_stderr(sys, msg.as_bytes());
                    return 1;
                }
            }
            if !quiet {
                let pt = PartTable {
                    scheme: b"gpt",
                    magic_offset: sector_size,
                    magic_bytes: b"EFI PART".to_vec(),
                    pt_uuid: format_gpt_guid_upper(&g),
                    parts: gpt_parts
                        .iter()
                        .map(|p| PartEntry {
                            nr: p.nr,
                            start_sec: p.start,
                            nr_sectors: p.size,
                            part_type: format_gpt_guid_upper(&p.type_guid),
                            name: Vec::new(),
                            uuid: format_gpt_guid_upper(&p.part_guid),
                            flags: format!("0x{:x}", p.attrs).into_bytes(),
                        })
                        .collect(),
                };
                out.push_str("\nNew situation:\n");
                out.push_str(&render_disklabel_section(&dev_s, sector_size, &pt));
                if !no_act {
                    out.push_str("\nThe partition table has been altered.\n");
                }
            }
            return emit_out(sys, prog, out.as_bytes());
        } else if (created || force_empty_label) && label_name == "dos" {
            if gpt_parts.len() > 4 {
                let msg = format!(
                    "{}: DOS primary partition limit (4) exceeded\n",
                    String::from_utf8_lossy(prog)
                );
                let _ = emit_stderr(sys, msg.as_bytes());
                return 1;
            }
            let mut ranges: Vec<(u64, u64)> = Vec::with_capacity(gpt_parts.len());
            let mut seen_slots = [false; 4];
            for p in &gpt_parts {
                if !(1..=4).contains(&p.nr) || seen_slots[(p.nr - 1) as usize] {
                    let msg = format!(
                        "{}: invalid or duplicate DOS partition slot {}\n",
                        String::from_utf8_lossy(prog),
                        p.nr
                    );
                    let _ = emit_stderr(sys, msg.as_bytes());
                    return 1;
                }
                seen_slots[(p.nr - 1) as usize] = true;
                if p.size == 0 || p.start < 1 {
                    let msg = format!(
                        "{}: invalid DOS partition {} geometry\n",
                        String::from_utf8_lossy(prog),
                        p.nr
                    );
                    let _ = emit_stderr(sys, msg.as_bytes());
                    return 1;
                }
                let Some(end) = p.start.checked_add(p.size) else {
                    let msg = format!(
                        "{}: DOS partition {} size overflow\n",
                        String::from_utf8_lossy(prog),
                        p.nr
                    );
                    let _ = emit_stderr(sys, msg.as_bytes());
                    return 1;
                };
                if end > total_sectors || p.start > u64::from(u32::MAX) || p.size > u64::from(u32::MAX) {
                    let msg = format!(
                        "{}: DOS partition {} exceeds disk/MBR bounds\n",
                        String::from_utf8_lossy(prog),
                        p.nr
                    );
                    let _ = emit_stderr(sys, msg.as_bytes());
                    return 1;
                }
                ranges.push((p.start, end));
            }
            ranges.sort_unstable();
            for win in ranges.windows(2) {
                if win[0].1 > win[1].0 {
                    let msg = format!(
                        "{}: DOS partitions overlap\n",
                        String::from_utf8_lossy(prog)
                    );
                    let _ = emit_stderr(sys, msg.as_bytes());
                    return 1;
                }
            }
            let mut mbr = [0u8; 512];
            if modifying_existing {
                if let Ok(rfd) = sys.open_file_read(dev) {
                    let mut orig = [0u8; 440];
                    if read_fd_slice(sys, rfd, 0, &mut orig) == 440 {
                        mbr[..440].copy_from_slice(&orig);
                    }
                    let _ = sys.close_fd(rfd);
                }
            }
            let disk_id = match dos_disk_id {
                Some(id) => id,
                None => {
                    let mut rnd = [0u8; 4];
                    if crate::common::fill_random_checked(sys, &mut rnd).is_ok() {
                        u32::from_le_bytes(rnd)
                    } else {
                        ((total_bytes as u32) ^ 0x5242_4D42).max(1)
                    }
                }
            };
            mbr[440..444].copy_from_slice(&disk_id.to_le_bytes());
            for (p, &(ptype, bootable)) in gpt_parts.iter().zip(dos_types.iter()) {
                let slot = (p.nr - 1) as usize;
                let off = 446 + slot * 16;
                mbr[off] = if bootable { 0x80 } else { 0x00 };
                mbr[off + 1] = 0xFE;
                mbr[off + 2] = 0xFF;
                mbr[off + 3] = 0xFF;
                mbr[off + 4] = ptype;
                mbr[off + 5] = 0xFE;
                mbr[off + 6] = 0xFF;
                mbr[off + 7] = 0xFF;
                mbr[off + 8..off + 12].copy_from_slice(&(p.start as u32).to_le_bytes());
                mbr[off + 12..off + 16].copy_from_slice(&(p.size as u32).to_le_bytes());
            }
            mbr[510] = 0x55;
            mbr[511] = 0xAA;
            if !quiet {
                out.push_str("Done.\n");
            }
            if !no_act {
                if do_backup {
                    if let Err(e) = write_pt_backup(sys, dev, backup_file.as_deref(), sector_size, total_bytes) {
                        let _ = emit_stderr(sys, &format_error(prog, Some(e), b"backup failed"));
                        return 1;
                    }
                }
                let Ok(fd) = crate::safe_fs::open_block_or_image_verified(sys, dev, true, false).map(|v| v.fd) else {
                    let mut err_ctx = b"cannot open ".to_vec();
                    err_ctx.extend_from_slice(dev);
                    let _ = emit_stderr(sys, &format_error(prog, Some(13), &err_ctx));
                    return 1;
                };
                if let Err(e) = crate::common::apply_device_lock(sys, fd, lock_mode) {
                    let _ = sys.close_fd(fd);
                    let mut err_ctx = b"cannot lock ".to_vec();
                    err_ctx.extend_from_slice(dev);
                    let _ = emit_stderr(sys, &format_error(prog, Some(e), &err_ctx));
                    return 1;
                }
                if !modifying_existing && wipe_mode == SfdiskWipeMode::Always {
                    if wipe_range_signatures(sys, fd, 0, total_bytes, sector_size, true).is_err() {
                        let _ = sys.close_fd(fd);
                        return 1;
                    }
                }
                let mut wr_ok = pwrite_all_fd(sys, fd, 0, &mbr).is_ok();
                if wr_ok && wipe_parts_mode == SfdiskWipeMode::Always {
                    for &(ps, psz) in &modified_ranges {
                        if wipe_range_signatures(
                            sys,
                            fd,
                            ps.saturating_mul(sector_size),
                            psz.saturating_mul(sector_size),
                            sector_size,
                            true,
                        )
                        .is_err()
                        {
                            wr_ok = false;
                            break;
                        }
                    }
                }
                let sync_ok = wr_ok && fsync_checked(sys, fd).is_ok();
                if wr_ok && sync_ok {
                    reread_pt_if_blkdev(sys, fd, no_reread || no_tell_kernel);
                }
                let cl_ok = sys.close_fd(fd).is_ok();
                if !wr_ok || !sync_ok || !cl_ok {
                    let msg = format!(
                        "{}: failed to write DOS partition table\n",
                        String::from_utf8_lossy(prog)
                    );
                    let _ = emit_stderr(sys, msg.as_bytes());
                    return 1;
                }
            }
            if !quiet {
                out.push_str("\nThe partition table has been altered.\n");
            }
            return emit_out(sys, prog, out.as_bytes());
        } else if created || force_empty_label {
            let msg = format!(
                "{}: writing '{label_name}' partition tables is not supported; use 'label: gpt' or 'label: dos'\n",
                String::from_utf8_lossy(prog)
            );
            let _ = emit_stderr(sys, msg.as_bytes());
            return 1;
        } else if !quiet {
            out.push_str("Done.\n");
            return emit_out(sys, prog, out.as_bytes());
        }
        return 0;
    }

    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustbox_sys::mock::MockSys;

    #[test]
    fn sfdisk_list_json_verify_and_id() {
        let mut disk = alloc::vec![0u8; 1024 * 1024];
        // MBR signature + disk id 0x12345678 + 1 partition at LBA 2048 size 100 type 0x83
        disk[440..444].copy_from_slice(&0x12345678u32.to_le_bytes());
        disk[446] = 0x80;
        disk[446 + 4] = 0x83;
        disk[446 + 8..446 + 12].copy_from_slice(&2048u32.to_le_bytes());
        disk[446 + 12..446 + 16].copy_from_slice(&100u32.to_le_bytes());
        disk[510] = 0x55;
        disk[511] = 0xAA;

        let mut sys = MockSys::default();
        sys.files.insert(b"/tmp/disk.img".to_vec(), disk.clone());
        assert_eq!(run(b"sfdisk", &[b"-l", b"/tmp/disk.img"], &mut sys), 0);
        assert!(sys.stdout.windows(b"dos".len()).any(|w| w == b"dos"));

        let mut sys2 = MockSys::default();
        sys2.files.insert(b"/tmp/disk.img".to_vec(), disk.clone());
        assert_eq!(run(b"sfdisk", &[b"-J", b"/tmp/disk.img"], &mut sys2), 0);
        assert!(sys2.stdout.starts_with(b"{\"partitiontable\":"));

        let mut sys3 = MockSys::default();
        sys3.files.insert(b"/tmp/disk.img".to_vec(), disk);
        assert_eq!(run(b"sfdisk", &[b"--part-type", b"/tmp/disk.img", b"1"], &mut sys3), 0);
        assert_eq!(sys3.stdout, b"0x83\n");

        // Unpartitioned disk rejects -a / -N / -A cleanly
        let mut sys4 = MockSys::default();
        sys4.files.insert(b"/tmp/disk.img".to_vec(), alloc::vec![0u8; 2 * 1024 * 1024]);
        assert_eq!(run(b"sfdisk", &[b"-a", b"/tmp/disk.img"], &mut sys4), 1);
        assert_eq!(run(b"sfdisk", &[b"-N", b"1", b"/tmp/disk.img"], &mut sys4), 1);
        assert_eq!(run(b"sfdisk", &[b"-A", b"/tmp/disk.img", b"1"], &mut sys4), 1);

        // 4Kn GPT uses 4 sectors for entry array (first_usable=6, bak_ent_lba=total-5)
        assert_eq!(gpt_entry_array_sectors(512), 32);
        assert_eq!(gpt_entry_array_sectors(4096), 4);

        // Overlapping GPT partitions rejected
        let p1 = PendingGptPart {
            nr: 1,
            start: 64,
            size: 100,
            type_guid: [0; 16],
            part_guid: [1; 16],
            attrs: 0,
            name: Vec::new(),
        };
        let p2 = PendingGptPart {
            nr: 2,
            start: 100,
            size: 50,
            type_guid: [0; 16],
            part_guid: [2; 16],
            attrs: 0,
            name: Vec::new(),
        };
        assert!(validate_gpt_parts(&[p1, p2], 34, 1000).is_err());
    }

    #[test]
    fn sfdisk_full_gpt_and_dos_manipulation_suite() {
        // 1. Create a 16 MiB GPT disk with 2 out-of-order partitions
        let mut sys = MockSys::default();
        sys.files.insert(b"/tmp/gpt.img".to_vec(), alloc::vec![0u8; 16 * 1024 * 1024]);
        sys.stdin = b"label: gpt\nstart=8192, size=2048\nstart=2048, size=2048\n".to_vec();
        assert_eq!(run(b"sfdisk", &[b"-q", b"/tmp/gpt.img"], &mut sys), 0);

        // 2. Reorder (-r) sorts partition 1 to start=2048 and partition 2 to start=8192
        sys.stdout.clear();
        assert_eq!(run(b"sfdisk", &[b"-r", b"/tmp/gpt.img"], &mut sys), 0);
        let (_, _, _, parts) = load_existing_gpt_table(&mut sys, b"/tmp/gpt.img", 512).unwrap();
        assert_eq!(parts.len(), 2);
        assert_eq!((parts[0].nr, parts[0].start), (1, 2048));
        assert_eq!((parts[1].nr, parts[1].start), (2, 8192));

        // 3. --part-label, --part-type, --part-uuid, --disk-id, -A on GPT
        assert_eq!(run(b"sfdisk", &[b"--part-label", b"/tmp/gpt.img", b"1", b"rootvol"], &mut sys), 0);
        sys.stdout.clear();
        assert_eq!(run(b"sfdisk", &[b"--part-label", b"/tmp/gpt.img", b"1"], &mut sys), 0);
        assert_eq!(sys.stdout, b"rootvol\n");

        let swap_type = b"0657FD6D-A4AB-43C4-84E5-0933C84B4F4F";
        assert_eq!(run(b"sfdisk", &[b"--part-type", b"/tmp/gpt.img", b"2", swap_type], &mut sys), 0);
        sys.stdout.clear();
        assert_eq!(run(b"sfdisk", &[b"--part-type", b"/tmp/gpt.img", b"2"], &mut sys), 0);
        assert_eq!(sys.stdout, b"0657FD6D-A4AB-43C4-84E5-0933C84B4F4F\n");

        let new_puuid = b"11111111-2222-4333-8444-555555555555";
        assert_eq!(run(b"sfdisk", &[b"--part-uuid", b"/tmp/gpt.img", b"1", new_puuid], &mut sys), 0);
        sys.stdout.clear();
        assert_eq!(run(b"sfdisk", &[b"--part-uuid", b"/tmp/gpt.img", b"1"], &mut sys), 0);
        assert_eq!(sys.stdout, b"11111111-2222-4333-8444-555555555555\n");

        let new_duuid = b"AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE";
        assert_eq!(run(b"sfdisk", &[b"--disk-id", b"/tmp/gpt.img", new_duuid], &mut sys), 0);
        sys.stdout.clear();
        assert_eq!(run(b"sfdisk", &[b"--disk-id", b"/tmp/gpt.img"], &mut sys), 0);
        assert_eq!(sys.stdout, b"AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE\n");

        assert_eq!(run(b"sfdisk", &[b"-A", b"/tmp/gpt.img", b"1"], &mut sys), 0);
        sys.stdout.clear();
        assert_eq!(run(b"sfdisk", &[b"-A", b"/tmp/gpt.img"], &mut sys), 0);
        assert!(String::from_utf8_lossy(&sys.stdout).contains("gpt.img1"));

        // 4. --append (-a) adds partition 3 while preserving 1 & 2; -N 2 resizes partition 2
        sys.stdin = b"start=12288, size=2048\n".to_vec();
        sys.stdin_pos = 0;
        assert_eq!(run(b"sfdisk", &[b"-q", b"-a", b"/tmp/gpt.img"], &mut sys), 0);
        let (_, _, _, parts_a) = load_existing_gpt_table(&mut sys, b"/tmp/gpt.img", 512).unwrap();
        assert_eq!(parts_a.len(), 3);
        assert_eq!((parts_a[2].nr, parts_a[2].start, parts_a[2].size), (3, 12288, 2048));

        sys.stdin = b", 3072\n".to_vec();
        sys.stdin_pos = 0;
        assert_eq!(run(b"sfdisk", &[b"-q", b"-N", b"2", b"/tmp/gpt.img"], &mut sys), 0);
        let (_, _, _, parts_n) = load_existing_gpt_table(&mut sys, b"/tmp/gpt.img", 512).unwrap();
        assert_eq!((parts_n[1].nr, parts_n[1].start, parts_n[1].size), (2, 8192, 3072));

        // 5. --delete removes partition 3 on GPT; --relocate gpt-bak-mini & gpt-bak-std succeed; --discard-free works
        assert_eq!(run(b"sfdisk", &[b"--delete", b"/tmp/gpt.img", b"3"], &mut sys), 0);
        let (_, _, _, parts_d) = load_existing_gpt_table(&mut sys, b"/tmp/gpt.img", 512).unwrap();
        assert_eq!(parts_d.len(), 2);
        assert_eq!(run(b"sfdisk", &[b"--relocate", b"gpt-bak-mini", b"/tmp/gpt.img"], &mut sys), 0);
        assert_eq!(run(b"sfdisk", &[b"--relocate", b"gpt-bak-std", b"/tmp/gpt.img"], &mut sys), 0);
        sys.stdout.clear();
        assert_eq!(run(b"sfdisk", &[b"-n", b"--discard-free", b"/tmp/gpt.img"], &mut sys), 0);
        assert!(String::from_utf8_lossy(&sys.stdout).contains("4096..8191"));
        assert_eq!(run(b"sfdisk", &[b"--discard-free", b"/tmp/gpt.img"], &mut sys), 1);

        // 6. DOS: create, -A, -r, -a, -N, -B backup
        sys.files.insert(b"/tmp/dos.img".to_vec(), alloc::vec![0u8; 8 * 1024 * 1024]);
        sys.stdin = b"label: dos\nstart=6144, size=2048, type=83\nstart=2048, size=2048, type=82\n".to_vec();
        sys.stdin_pos = 0;
        assert_eq!(run(b"sfdisk", &[b"-q", b"/tmp/dos.img"], &mut sys), 0);
        assert_eq!(run(b"sfdisk", &[b"-r", b"/tmp/dos.img"], &mut sys), 0);
        assert_eq!(run(b"sfdisk", &[b"-A", b"/tmp/dos.img", b"2"], &mut sys), 0);
        let (_, dos_p) = load_existing_dos_table(&mut sys, b"/tmp/dos.img").unwrap();
        assert_eq!((dos_p[0].0.start, dos_p[0].1, dos_p[0].2), (2048, 0x82, false));
        assert_eq!((dos_p[1].0.start, dos_p[1].1, dos_p[1].2), (6144, 0x83, true));

        sys.stdin = b"start=10240, size=1024, type=83\n".to_vec();
        sys.stdin_pos = 0;
        assert_eq!(run(b"sfdisk", &[b"-q", b"-a", b"-O", b"/tmp/dos.bak", b"-b", b"/tmp/dos.img"], &mut sys), 0);
        assert!(sys.files.contains_key(b"/tmp/dos.bak".as_slice()));
        let (_, dos_p2) = load_existing_dos_table(&mut sys, b"/tmp/dos.img").unwrap();
        assert_eq!(dos_p2.len(), 3);
        assert_eq!((dos_p2[2].0.nr, dos_p2[2].0.start, dos_p2[2].0.size), (3, 10240, 1024));
    }
}
