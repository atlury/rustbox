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

const SPECS: [OptSpec<'static>; 31] = [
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

    let mut list_types = false;
    let mut dump = false;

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
            OptEvent::Option { val, .. } => match val {
                84 => list_types = true,
                100 => dump = true,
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

    if list_types {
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

    if dump {
        let Some(dev) = parsed.operands.first() else {
            let msg = format!("{}: no disk device specified\n", String::from_utf8_lossy(prog));
            let _ = emit_stderr(sys, msg.as_bytes());
            return 1;
        };
        let fd = match sys.open_file_read(dev) {
            Ok(fd) => fd,
            Err(e) => {
                let mut err_ctx = b"cannot open ".to_vec();
                err_ctx.extend_from_slice(dev);
                let msg = format_error(prog, Some(e), &err_ctx);
                let _ = emit_stderr(sys, &msg);
                return 1;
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

        let Some(pt) = probe_partition_table(total, 512, &[], None, |off, dst| {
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
            return 1;
        };

        let mut out = format!(
            "label: {}\nlabel-id: 0x{}\ndevice: {}\nunit: sectors\n\n",
            String::from_utf8_lossy(pt.scheme),
            String::from_utf8_lossy(&pt.pt_uuid),
            String::from_utf8_lossy(dev)
        );
        let dev_s = String::from_utf8_lossy(dev);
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

    0
}
