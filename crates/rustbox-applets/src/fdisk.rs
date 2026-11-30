// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::blkid_probe::probe_partition_table;
use rustbox_core::diag::{format_error, short_program_name};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{format_ul_version, parse_ul_size_or_err, ul_size_to_human};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const SPECS: [OptSpec<'static>; 20] = [
    OptSpec { long: "sector-size", short: Some(b'b'), arg_kind: OptArgKind::Required, val: b'b' as i32 },
    OptSpec { long: "protect-boot", short: Some(b'B'), arg_kind: OptArgKind::None, val: b'B' as i32 },
    OptSpec { long: "compatibility", short: Some(b'c'), arg_kind: OptArgKind::Optional, val: b'c' as i32 },
    OptSpec { long: "color", short: Some(b'L'), arg_kind: OptArgKind::Optional, val: b'L' as i32 },
    OptSpec { long: "list", short: Some(b'l'), arg_kind: OptArgKind::None, val: b'l' as i32 },
    OptSpec { long: "list-details", short: Some(b'x'), arg_kind: OptArgKind::None, val: b'x' as i32 },
    OptSpec { long: "noauto-pt", short: Some(b'n'), arg_kind: OptArgKind::None, val: b'n' as i32 },
    OptSpec { long: "output", short: Some(b'o'), arg_kind: OptArgKind::Required, val: b'o' as i32 },
    OptSpec { long: "type", short: Some(b't'), arg_kind: OptArgKind::Required, val: b't' as i32 },
    OptSpec { long: "units", short: Some(b'u'), arg_kind: OptArgKind::Optional, val: b'u' as i32 },
    OptSpec { long: "getsz", short: Some(b's'), arg_kind: OptArgKind::None, val: b's' as i32 },
    OptSpec { long: "bytes", short: None, arg_kind: OptArgKind::None, val: 256 },
    OptSpec { long: "lock", short: None, arg_kind: OptArgKind::Optional, val: 257 },
    OptSpec { long: "wipe", short: Some(b'w'), arg_kind: OptArgKind::Required, val: b'w' as i32 },
    OptSpec { long: "wipe-partitions", short: Some(b'W'), arg_kind: OptArgKind::Required, val: b'W' as i32 },
    OptSpec { long: "cylinders", short: Some(b'C'), arg_kind: OptArgKind::Required, val: b'C' as i32 },
    OptSpec { long: "heads", short: Some(b'H'), arg_kind: OptArgKind::Required, val: b'H' as i32 },
    OptSpec { long: "sectors", short: Some(b'S'), arg_kind: OptArgKind::Required, val: b'S' as i32 },
    OptSpec { long: "", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
    OptSpec { long: "", short: Some(b'V'), arg_kind: OptArgKind::None, val: b'V' as i32 },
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
        "\nUsage:\n {p} [options] <disk>         change partition table\n {p} [options] -l [<disk>...] list partition table(s)\n\nDisplay or manipulate a disk partition table.\n\nOptions:\n -b, --sector-size <size>      physical and logical sector size\n -B, --protect-boot            don't erase bootbits when creating a new label\n -c, --compatibility[=<mode>]  mode is 'dos' or 'nondos' (default)\n -L, --color[=<when>]          colorize output (auto, always or never)\n                                 colors are enabled by default\n -l, --list                    display partitions and exit\n -x, --list-details            like --list but with more details\n -n, --noauto-pt               don't create default partition table on empty devices\n -o, --output <list>           output columns\n -t, --type <type>             recognize specified partition table type only\n -u, --units[=<unit>]          display units: 'cylinders' or 'sectors' (default)\n -s, --getsz                   display device size in 512-byte sectors [DEPRECATED]\n     --bytes                   print SIZE in bytes rather than in human readable format\n     --lock[=<mode>]           use exclusive device lock (yes, no or nonblock)\n -w, --wipe <mode>             wipe signatures (auto, always or never)\n -W, --wipe-partitions <mode>  wipe signatures from new partitions (auto, always or never)\n\n -C, --cylinders <number>      specify the number of cylinders\n -H, --heads <number>          specify the number of heads\n -S, --sectors <number>        specify the number of sectors per track\n\n -h, --help                    display this help\n -V, --version                 display version\n\nAvailable output columns:\n gpt: Device Start End Sectors Size Type Type-UUID Attrs Name UUID\n dos: Device Start End Sectors Cylinders Size Type Id Attrs Boot End-C/H/S\n      Start-C/H/S\n bsd: Slice Start End Sectors Cylinders Size Type Bsize Cpg Fsize\n sgi: Device Start End Sectors Cylinders Size Type Id Attrs\n sun: Device Start End Sectors Cylinders Size Type Id Flags\n\nFor more details see fdisk(8).\n"
    )
    .into_bytes()
}

fn read_prefix(sys: &mut dyn Sys, fd: i32, cap: usize) -> Vec<u8> {
    let mut buf = alloc::vec![0u8; cap];
    let mut got = 0usize;
    while got < cap {
        match sys.read_fd(fd, &mut buf[got..]) {
            Ok(0) | Err(_) => break,
            Ok(n) => got += n,
        }
    }
    buf.truncate(got);
    buf
}

fn inspect_disk(
    sys: &mut dyn Sys,
    prog: &[u8],
    dev: &[u8],
    sector_size: u64,
    details: bool,
    filter_type: Option<&[u8]>,
    show_size_only: bool,
) -> Result<String, i32> {
    let fd = sys.open_file_read(dev).map_err(|e| {
        let msg = format_error(prog, Some(e), &[b"cannot open ", dev].concat());
        let _ = emit_stderr(sys, &msg);
        1
    })?;
    let total_bytes = match sys.fstat_fd(fd) {
        Ok(st) if st.size > 0 => st.size as u64,
        _ => sys.blkdev_get_size_bytes(fd).unwrap_or(0),
    };
    if show_size_only {
        let _ = sys.close_fd(fd);
        return Ok(format!("{}\n", total_bytes / 512));
    }
    let head = read_prefix(sys, fd, 65536);
    let _ = sys.close_fd(fd);

    let nsectors = total_bytes / sector_size;
    let strsz = String::from_utf8_lossy(&ul_size_to_human(total_bytes, true, true, true)).into_owned();
    let mut out = format!(
        "Disk {}: {strsz}, {total_bytes} bytes, {nsectors} sectors\nUnits: sectors of 1 * {sector_size} = {sector_size} bytes\nSector size (logical/physical): {sector_size} bytes / {sector_size} bytes\nI/O size (minimum/optimal): {sector_size} bytes / {sector_size} bytes\n",
        String::from_utf8_lossy(dev),
    );

    if let Some(pt) = probe_partition_table(total_bytes, sector_size, &[], filter_type, |off, dst| {
        let start = off as usize;
        if start >= head.len() {
            return 0;
        }
        let n = dst.len().min(head.len() - start);
        dst[..n].copy_from_slice(&head[start..start + n]);
        n
    }) {
        out.push_str(&format!(
            "Disklabel type: {}\n",
            String::from_utf8_lossy(pt.scheme)
        ));
        if !details && !pt.pt_uuid.is_empty() {
            let prefix = if pt.scheme == b"dos" { "0x" } else { "" };
            out.push_str(&format!(
                "Disk identifier: {prefix}{}\n",
                String::from_utf8_lossy(&pt.pt_uuid)
            ));
        }
        if !pt.parts.is_empty() {
            out.push('\n');
            out.push_str("Device     Start End Sectors Size Type\n");
            let dev_s = String::from_utf8_lossy(dev);
            for p in &pt.parts {
                let end = p.start_sec.saturating_add(p.nr_sectors.saturating_sub(1));
                let sz = String::from_utf8_lossy(&ul_size_to_human(
                    p.nr_sectors.saturating_mul(sector_size),
                    false,
                    false,
                    false,
                ))
                .into_owned();
                out.push_str(&format!(
                    "{dev_s}{} {} {} {} {sz} {}\n",
                    p.nr,
                    p.start_sec,
                    end,
                    p.nr_sectors,
                    String::from_utf8_lossy(&p.part_type)
                ));
            }
        }
    }
    Ok(out)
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

    let mut list = false;
    let mut details = false;
    let mut show_size = false;
    let mut sector_size = 512u64;
    let mut filter_type: Option<Vec<u8>> = None;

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
                98 => match parse_ul_size_or_err(prog, arg.unwrap_or(b""), b"invalid sector size argument") {
                    Ok(v) if v >= 512 && v.is_power_of_two() => sector_size = v,
                    Ok(_) => {
                        let msg = format!("{}: invalid sector size\n", String::from_utf8_lossy(prog));
                        let _ = emit_stderr(sys, msg.as_bytes());
                        return 1;
                    }
                    Err(e) => {
                        let _ = emit_stderr(sys, &e);
                        return 1;
                    }
                },
                108 => list = true,
                120 => {
                    list = true;
                    details = true;
                }
                115 => show_size = true,
                116 => filter_type = arg.map(|a| a.to_vec()),
                104 => {
                    let h = format_help(prog);
                    return emit_out(sys, prog, &h);
                }
                86 => {
                    let v = format_ul_version(prog);
                    return emit_out(sys, prog, &v);
                }
                _ => {}
            },
        }
    }

    if list || show_size {
        if parsed.operands.is_empty() {
            return 0;
        }
        let mut combined = String::new();
        for (idx, dev) in parsed.operands.iter().enumerate() {
            if idx > 0 {
                combined.push('\n');
            }
            match inspect_disk(
                sys,
                prog,
                dev,
                sector_size,
                details,
                filter_type.as_deref(),
                show_size,
            ) {
                Ok(s) => combined.push_str(&s),
                Err(rc) => return rc,
            }
        }
        return emit_out(sys, prog, combined.as_bytes());
    }

    if parsed.operands.is_empty() {
        let msg = format!(
            "{}: bad usage\nTry '{} --help' for more information.\n",
            String::from_utf8_lossy(prog),
            String::from_utf8_lossy(prog)
        );
        let _ = emit_stderr(sys, msg.as_bytes());
        return 1;
    }

    match inspect_disk(
        sys,
        prog,
        parsed.operands[0],
        sector_size,
        false,
        filter_type.as_deref(),
        false,
    ) {
        Ok(_) => 0,
        Err(rc) => rc,
    }
}
