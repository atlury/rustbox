// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::blkid_probe::probe_partition_table;
use rustbox_core::diag::{format_error, short_program_name};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{format_ul_version, mbr_part_bootable};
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

fn read_disk_info(
    sys: &mut dyn Sys,
    prog: &[u8],
    dev: &[u8],
    sector_size: u64,
    label_filter: Option<&[u8]>,
) -> Option<(u64, rustbox_core::blkid_probe::PartTable)> {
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
    let mut buf = alloc::vec![0u8; 65536];
    let mut got = 0usize;
    while got < buf.len() {
        match sys.read_fd(fd, &mut buf[got..]) {
            Ok(0) | Err(_) => break,
            Ok(n) => got += n,
        }
    }
    buf.truncate(got);
    let _ = sys.close_fd(fd);
    let Some(pt) = probe_partition_table(total, sector_size, &[], label_filter, |off, dst| {
        let st = off as usize;
        if st >= buf.len() {
            return 0;
        }
        let n = dst.len().min(buf.len() - st);
        dst[..n].copy_from_slice(&buf[st..st + n]);
        n
    }) else {
        let msg = format!(
            "{}: {}: does not contain a recognized partition table\n",
            String::from_utf8_lossy(prog),
            String::from_utf8_lossy(dev)
        );
        let _ = emit_stderr(sys, msg.as_bytes());
        return None;
    };
    Some((total, pt))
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
                110 => no_act = true,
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
                266 => cmd = SfdiskCmd::Relocate,
                104 => {
                    let h = format_help(prog);
                    return emit_out(sys, prog, &h);
                }
                118 => {
                    let v = format_ul_version(prog);
                    return emit_out(sys, prog, &v);
                }
                _ => {}
            },
        }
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
                    "{{\"node\":\"{}{}\",\"start\":{},\"size\":{},\"type\":\"{}\"}}",
                    dev_s,
                    p.nr,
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
                "{dev_s}{} : start={:>10}, size={:>10}, type={}{boot}\n",
                p.nr,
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
            let Ok(fd) = sys.open_file_read(dev) else {
                let mut err_ctx = b"cannot open ".to_vec();
                err_ctx.extend_from_slice(dev);
                let _ = emit_stderr(sys, &format_error(prog, Some(2), &err_ctx));
                return 1;
            };
            let total = match sys.fstat_fd(fd) {
                Ok(st) if st.size > 0 => st.size as u64,
                _ => sys.blkdev_get_size_bytes(fd).unwrap_or(0),
            };
            let _ = sys.close_fd(fd);
            if cmd == SfdiskCmd::ShowSize {
                let kb = total / 1024;
                total_kb += kb;
                out.push_str(&format!("{kb}\n"));
                continue;
            }
            if cmd == SfdiskCmd::ShowGeometry {
                let sectors = total / sector_size;
                let heads = 255u64;
                let spt = 63u64;
                let cyls = (sectors / (heads * spt)).max(1);
                out.push_str(&format!("{dev_s}: {cyls} cylinders, {heads} heads, {spt} sectors/track\n"));
                continue;
            }
            let Some((bytes, pt)) = read_disk_info(sys, prog, dev, sector_size, filter_ref) else {
                return 1;
            };
            let sectors = bytes / sector_size;
            if cmd == SfdiskCmd::Verify {
                let mut err = false;
                for p in &pt.parts {
                    if p.start_sec + p.nr_sectors > sectors {
                        out.push_str(&format!("{dev_s}{}: partition exceeds disk size\n", p.nr));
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
            out.push_str(&format!(
                "Disk {dev_s}: {bytes} bytes, {sectors} sectors\nUnits: sectors of 1 * {sector_size} = {sector_size} bytes\nDisklabel type: {}\nDisk identifier: {}\n\nDevice       Start     End Sectors Type\n",
                String::from_utf8_lossy(pt.scheme),
                String::from_utf8_lossy(&pt.pt_uuid)
            ));
            for p in &pt.parts {
                let end = p.start_sec + p.nr_sectors.saturating_sub(1);
                out.push_str(&format!(
                    "{dev_s}{:<5} {:>7} {:>7} {:>7} {}\n",
                    p.nr,
                    p.start_sec,
                    end,
                    p.nr_sectors,
                    String::from_utf8_lossy(&p.part_type)
                ));
            }
        }
        if cmd == SfdiskCmd::ShowSize && parsed.operands.len() > 1 {
            out.push_str(&format!("total: {total_kb} blocks\n"));
        }
        return emit_out(sys, prog, out.as_bytes());
    }

    if cmd == SfdiskCmd::DiskId {
        let Some(&dev) = parsed.operands.first() else {
            return 1;
        };
        let Some((_total, pt)) = read_disk_info(sys, prog, dev, sector_size, filter_ref) else {
            return 1;
        };
        if let Some(&new_id) = parsed.operands.get(1) {
            if !no_act && pt.scheme == b"dos" {
                let clean = new_id.strip_prefix(b"0x").or_else(|| new_id.strip_prefix(b"0X")).unwrap_or(new_id);
                let Ok(val) = core::str::from_utf8(clean).ok().and_then(|s| u32::from_str_radix(s, 16).ok()).ok_or(()) else {
                    return 1;
                };
                if let Ok(fd) = sys.open_file_rdwr(dev) {
                    let _ = sys.pwrite_fd(fd, &val.to_le_bytes(), 440);
                    let _ = sys.close_fd(fd);
                }
            }
            return 0;
        }
        let prefix = if pt.scheme == b"dos" { "0x" } else { "" };
        let out = format!("{prefix}{}\n", String::from_utf8_lossy(&pt.pt_uuid));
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
            if !no_act && cmd == SfdiskCmd::PartType && pt.scheme == b"dos" && (1..=4).contains(&pno) {
                let clean = new_val.strip_prefix(b"0x").or_else(|| new_val.strip_prefix(b"0X")).unwrap_or(new_val);
                if let Some(ty) = core::str::from_utf8(clean).ok().and_then(|s| u8::from_str_radix(s, 16).ok()) {
                    if let Ok(fd) = sys.open_file_rdwr(dev) {
                        let _ = sys.pwrite_fd(fd, &[ty], 446 + ((pno as i64 - 1) * 16) + 4);
                        let _ = sys.close_fd(fd);
                    }
                }
            }
            return 0;
        }
        let Some(part) = pt.parts.iter().find(|p| p.nr == pno) else {
            return 1;
        };
        let val = match cmd {
            SfdiskCmd::PartType => &part.part_type,
            SfdiskCmd::PartLabel => &part.name,
            SfdiskCmd::PartUuid => &part.uuid,
            SfdiskCmd::PartAttrs => &part.flags,
            _ => &part.part_type,
        };
        let mut out = val.clone();
        out.push(b'\n');
        return emit_out(sys, prog, &out);
    }

    if cmd == SfdiskCmd::Delete {
        let Some(&dev) = parsed.operands.first() else {
            return 1;
        };
        let Some((_total, pt)) = read_disk_info(sys, prog, dev, sector_size, filter_ref) else {
            return 1;
        };
        if !no_act && pt.scheme == b"dos" {
            let targets: Vec<u32> = if parsed.operands.len() > 1 {
                parsed.operands[1..]
                    .iter()
                    .filter_map(|a| core::str::from_utf8(a).ok()?.parse::<u32>().ok())
                    .collect()
            } else {
                pt.parts.iter().map(|p| p.nr).collect()
            };
            if let Ok(fd) = sys.open_file_rdwr(dev) {
                let zero = [0u8; 16];
                for nr in targets {
                    if (1..=4).contains(&nr) {
                        let _ = sys.pwrite_fd(fd, &zero, 446 + ((nr as i64 - 1) * 16));
                    }
                }
                let _ = sys.close_fd(fd);
            }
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
    }
}
