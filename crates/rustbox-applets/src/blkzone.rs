// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    format_ul_version, format_ul_warn, format_ul_warnx, parse_ul_size_or_err, parse_ul_u32_or_err,
};
use rustbox_sys::{BlkZoneInfo, Sys};

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

fn emit_out(sys: &mut dyn Sys, prog: &[u8], data: &[u8]) -> i32 {
    match write_stdout_checked(sys, prog, data, 1) {
        Ok(()) => 0,
        Err(rc) => rc,
    }
}

const SECTOR_SHIFT: u32 = 9;
const ZONE_REPORT_DEF_ZONES: u32 = 8192;

#[derive(Clone, Copy, PartialEq, Eq)]
enum ZoneCmd {
    Report,
    Capacity,
    Reset,
    Open,
    Close,
    Finish,
}

fn parse_zone_cmd(s: &[u8]) -> Option<ZoneCmd> {
    match s {
        b"report" => Some(ZoneCmd::Report),
        b"capacity" => Some(ZoneCmd::Capacity),
        b"reset" => Some(ZoneCmd::Reset),
        b"open" => Some(ZoneCmd::Open),
        b"close" => Some(ZoneCmd::Close),
        b"finish" => Some(ZoneCmd::Finish),
        _ => None,
    }
}

fn zone_type_str(t: u8) -> &'static str {
    match t {
        0x1 => "CONVENTIONAL",
        0x2 => "SEQ_WRITE_REQUIRED",
        0x3 => "SEQ_WRITE_PREFERRED",
        _ => "UNKNOWN",
    }
}

fn zone_cond_str(c: u8) -> &'static str {
    match c {
        0x0 => "nw",
        0x1 => "em",
        0x2 => "oi",
        0x3 => "oe",
        0x4 => "cl",
        0xd => "ro",
        0xe => "fu",
        0xf => "of",
        _ => "??",
    }
}

fn parse_sectors_arg(prog: &[u8], s: &[u8], msg: &[u8], sector_size: u64) -> Result<u64, Vec<u8>> {
    // Wait: if arg ends with unit letter (not B?), util-linux blkzone divides byte size by 512.
    // Plain number (no unit) is already in 512-byte sectors!
    let has_suffix = s.last().is_some_and(|&c| c.is_ascii_alphabetic());
    let val = parse_ul_size_or_err(prog, s, msg)?;
    if has_suffix {
        Ok(val / sector_size)
    } else {
        Ok(val)
    }
}

fn format_help(prog: &[u8]) -> Vec<u8> {
    let p = String::from_utf8_lossy(prog);
    format!(
        "\nUsage:\n {p} <command> [options] <device>\n\nRun zone command on the given block device.\n\nCommands:\n report       Report zone information about the given device\n capacity     Report sum of zone capacities for the given device\n reset        Reset a range of zones.\n open         Open a range of zones.\n close        Close a range of zones.\n finish       Set a range of zones to Full.\n\nOptions:\n -o, --offset <sector>  start sector of zone to act (in 512-byte sectors)\n -l, --length <sectors> maximum sectors to act (in 512-byte sectors)\n -c, --count <number>   maximum number of zones\n -f, --force            enforce on block devices used by the system\n -v, --verbose          display more details\n\n -h, --help             display this help\n -V, --version          display version\n\nArguments:\n Values for <sector> and <sectors> may be followed by a suffix: KiB, MiB,\n GiB, TiB, PiB, EiB, ZiB, or YiB (where the \"iB\" is optional).\n\nFor more details see blkzone(8).\n"
    )
    .into_bytes()
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let prog = short_program_name(program_name);
    let specs = [
        OptSpec { long: "offset", short: Some(b'o'), arg_kind: OptArgKind::Required, val: b'o' as i32 },
        OptSpec { long: "length", short: Some(b'l'), arg_kind: OptArgKind::Required, val: b'l' as i32 },
        OptSpec { long: "count", short: Some(b'c'), arg_kind: OptArgKind::Required, val: b'c' as i32 },
        OptSpec { long: "force", short: Some(b'f'), arg_kind: OptArgKind::None, val: b'f' as i32 },
        OptSpec { long: "verbose", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'v' as i32 },
        OptSpec { long: "help", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
        OptSpec { long: "version", short: Some(b'V'), arg_kind: OptArgKind::None, val: b'V' as i32 },
    ];

    let parsed = match parse_getopt_long(
        prog,
        args,
        &specs,
        GetoptMode::Permute,
        is_posixly_correct(sys),
        current_locale(sys),
    ) {
        Ok(p) => p,
        Err(e) => {
            emit_stderr(sys, &e.stderr);
            return 1;
        }
    };

    let mut offset_arg: Option<&[u8]> = None;
    let mut length_arg: Option<&[u8]> = None;
    let mut count: u32 = 0;
    let mut force = false;
    let mut verbose = false;
    let positionals = parsed.operands;

    for ev in parsed.events {
        match ev {
            OptEvent::Help => return emit_out(sys, prog, &format_help(prog)),
            OptEvent::Version => return emit_out(sys, prog, &format_ul_version(prog)),
            OptEvent::Option { val, arg } => match val as u8 {
                b'o' => offset_arg = arg,
                b'l' => length_arg = arg,
                b'c' => {
                    if let Some(v) = arg {
                        match parse_ul_u32_or_err(prog, v, b"failed to parse number of zones") {
                            Ok(n) => count = n,
                            Err(e) => {
                                emit_stderr(sys, &e);
                                return 1;
                            }
                        }
                    }
                }
                b'f' => force = true,
                b'v' => verbose = true,
                b'h' => return emit_out(sys, prog, &format_help(prog)),
                b'V' => return emit_out(sys, prog, &format_ul_version(prog)),
                _ => {}
            },
        }
    }

    if let Some(v) = offset_arg {
        if let Err(e) = parse_sectors_arg(prog, v, b"failed to parse offset", 512) {
            emit_stderr(sys, &e);
            return 1;
        }
    }
    if let Some(v) = length_arg {
        if let Err(e) = parse_sectors_arg(prog, v, b"failed to parse length", 512) {
            emit_stderr(sys, &e);
            return 1;
        }
    }

    if positionals.is_empty() {
        emit_stderr(sys, &format_ul_warnx(prog, b"no command specified"));
        return 1;
    }

    let Some(cmd) = parse_zone_cmd(positionals[0]) else {
        let mut text = Vec::from(positionals[0]);
        text.extend_from_slice(b" is not valid command name");
        emit_stderr(sys, &format_ul_warnx(prog, &text));
        return 1;
    };

    if positionals.len() < 2 {
        emit_stderr(sys, &format_ul_warnx(prog, b"no device specified"));
        return 1;
    }
    if positionals.len() > 2 {
        emit_stderr(sys, &format_ul_warnx(prog, b"unexpected number of arguments"));
        return 1;
    }

    let dev = positionals[1];
    let write = !matches!(cmd, ZoneCmd::Report | ZoneCmd::Capacity);
    let excl = write && !force;
    let fd = match sys.open_blkzone_dev(dev, write, excl) {
        Ok(fd) => fd,
        Err(e) => {
            let mut m = b"cannot open ".to_vec();
            m.extend_from_slice(dev);
            emit_stderr(sys, &format_ul_warn(prog, &m, e));
            return 1;
        }
    };

    let st = match sys.fstat_fd(fd) {
        Ok(st) => st,
        Err(e) => {
            let _ = sys.close_fd(fd);
            let mut m = b"stat of ".to_vec();
            m.extend_from_slice(dev);
            m.extend_from_slice(b" failed");
            emit_stderr(sys, &format_ul_warn(prog, &m, e));
            return 1;
        }
    };
    if (st.mode & 0o170000) != 0o060000 {
        let _ = sys.close_fd(fd);
        let mut m = Vec::from(dev);
        m.extend_from_slice(b": not a block device");
        emit_stderr(sys, &format_ul_warnx(prog, &m));
        return 1;
    }

    let total_bytes = match sys.blkdev_get_size_bytes(fd) {
        Ok(sz) => sz,
        Err(e) => {
            let _ = sys.close_fd(fd);
            let mut m = b"ioctl failed on ".to_vec();
            m.extend_from_slice(dev);
            emit_stderr(sys, &format_ul_warn(prog, &m, e));
            return 1;
        }
    };
    let total_sectors = total_bytes >> SECTOR_SHIFT;

    let sector = match offset_arg {
        Some(v) => match parse_sectors_arg(prog, v, b"failed to parse offset", 512) {
            Ok(x) => x,
            Err(e) => {
                let _ = sys.close_fd(fd);
                emit_stderr(sys, &e);
                return 1;
            }
        },
        None => 0,
    };
    let length = match length_arg {
        Some(v) => match parse_sectors_arg(prog, v, b"failed to parse length", 512) {
            Ok(x) => x,
            Err(e) => {
                let _ = sys.close_fd(fd);
                emit_stderr(sys, &e);
                return 1;
            }
        },
        None => 0,
    };

    if sector >= total_sectors {
        let _ = sys.close_fd(fd);
        let mut m = Vec::from(dev);
        m.extend_from_slice(b": offset is greater than or equal to device size");
        emit_stderr(sys, &format_ul_warnx(prog, &m));
        return 1;
    }

    let max_len = total_sectors - sector;
    let nr_sectors = if length == 0 || length > max_len {
        max_len
    } else {
        length
    };

    let rc = match cmd {
        ZoneCmd::Report => {
            let mut remaining = if count == 0 { u32::MAX } else { count };
            let mut cur_sector = sector;
            let end_sector = sector.saturating_add(nr_sectors);
            let mut out = Vec::new();
            let mut exit_code = 0;
            while cur_sector < end_sector && remaining > 0 {
                let batch = remaining.min(ZONE_REPORT_DEF_ZONES);
                match sys.blkzone_report_ioctl(fd, cur_sector, batch) {
                    Ok(zones) => {
                        if zones.is_empty() {
                            break;
                        }
                        for z in &zones {
                            if z.start >= end_sector || remaining == 0 {
                                break;
                            }
                            format_zone_line(z, &mut out);
                            cur_sector = z.start.saturating_add(z.len);
                            if count != 0 {
                                remaining -= 1;
                            }
                        }
                    }
                    Err(e) => {
                        let mut m = Vec::from(dev);
                        m.extend_from_slice(b": BLKREPORTZONE ioctl failed");
                        emit_stderr(sys, &format_ul_warn(prog, &m, e));
                        exit_code = 1;
                        break;
                    }
                }
            }
            if exit_code == 0 {
                if verbose {
                    let s = format!("Found {} zones\n", out.split(|&b| b == b'\n').count().saturating_sub(1));
                    out.extend_from_slice(s.as_bytes());
                }
                exit_code = emit_out(sys, prog, &out);
            }
            exit_code
        }
        ZoneCmd::Capacity => {
            let mut remaining = if count == 0 { u32::MAX } else { count };
            let mut cur_sector = sector;
            let end_sector = sector.saturating_add(nr_sectors);
            let mut sum_cap: u64 = 0;
            let mut exit_code = 0;
            while cur_sector < end_sector && remaining > 0 {
                let batch = remaining.min(ZONE_REPORT_DEF_ZONES);
                match sys.blkzone_report_ioctl(fd, cur_sector, batch) {
                    Ok(zones) => {
                        if zones.is_empty() {
                            break;
                        }
                        for z in &zones {
                            if z.start >= end_sector || remaining == 0 {
                                break;
                            }
                            sum_cap = sum_cap.saturating_add(z.capacity);
                            cur_sector = z.start.saturating_add(z.len);
                            if count != 0 {
                                remaining -= 1;
                            }
                        }
                    }
                    Err(e) => {
                        let mut m = Vec::from(dev);
                        m.extend_from_slice(b": BLKREPORTZONE ioctl failed");
                        emit_stderr(sys, &format_ul_warn(prog, &m, e));
                        exit_code = 1;
                        break;
                    }
                }
            }
            if exit_code == 0 {
                let line = format!("0x{:09x}\n", sum_cap);
                exit_code = emit_out(sys, prog, line.as_bytes());
            }
            exit_code
        }
        ZoneCmd::Reset | ZoneCmd::Open | ZoneCmd::Close | ZoneCmd::Finish => {
            let op_cmd = match cmd {
                ZoneCmd::Reset => 0,
                ZoneCmd::Open => 1,
                ZoneCmd::Close => 2,
                ZoneCmd::Finish => 3,
                ZoneCmd::Report | ZoneCmd::Capacity => unreachable!(),
            };
            let first = match sys.blkzone_report_ioctl(fd, sector, 1) {
                Ok(zones) => match zones.into_iter().next() {
                    Some(z) if z.len > 0 => z,
                    _ => {
                        let mut m = Vec::from(dev);
                        m.extend_from_slice(b": no zones found at offset");
                        emit_stderr(sys, &format_ul_warnx(prog, &m));
                        let _ = sys.close_fd(fd);
                        return 1;
                    }
                },
                Err(e) => {
                    let mut m = Vec::from(dev);
                    m.extend_from_slice(b": BLKREPORTZONE ioctl failed");
                    emit_stderr(sys, &format_ul_warn(prog, &m, e));
                    let _ = sys.close_fd(fd);
                    return 1;
                }
            };
            if sector != first.start {
                let mut m = Vec::from(dev);
                m.extend_from_slice(b": offset is not aligned to zone start");
                emit_stderr(sys, &format_ul_warnx(prog, &m));
                let _ = sys.close_fd(fd);
                return 1;
            }
            let mut eff_sectors = nr_sectors;
            if count > 0 {
                let mut remaining = count;
                let mut cur_sector = sector;
                let end_sector = sector.saturating_add(max_len);
                let mut sum_len = 0u64;
                while cur_sector < end_sector && remaining > 0 {
                    let batch = remaining.min(ZONE_REPORT_DEF_ZONES);
                    match sys.blkzone_report_ioctl(fd, cur_sector, batch) {
                        Ok(zones) => {
                            if zones.is_empty() {
                                break;
                            }
                            for z in &zones {
                                if z.start >= end_sector || remaining == 0 || z.len == 0 {
                                    break;
                                }
                                sum_len = sum_len.saturating_add(z.len);
                                cur_sector = z.start.saturating_add(z.len);
                                remaining -= 1;
                            }
                        }
                        Err(e) => {
                            let mut m = Vec::from(dev);
                            m.extend_from_slice(b": BLKREPORTZONE ioctl failed");
                            emit_stderr(sys, &format_ul_warn(prog, &m, e));
                            let _ = sys.close_fd(fd);
                            return 1;
                        }
                    }
                }
                if sum_len == 0 {
                    let mut m = Vec::from(dev);
                    m.extend_from_slice(b": no zones selected");
                    emit_stderr(sys, &format_ul_warnx(prog, &m));
                    let _ = sys.close_fd(fd);
                    return 1;
                }
                eff_sectors = if length == 0 {
                    sum_len.min(max_len)
                } else {
                    nr_sectors.min(sum_len)
                };
            } else if length > 0 && eff_sectors < max_len && (eff_sectors % first.len) != 0 {
                let mut m = Vec::from(dev);
                m.extend_from_slice(b": length is not aligned to zone size");
                emit_stderr(sys, &format_ul_warnx(prog, &m));
                let _ = sys.close_fd(fd);
                return 1;
            }
            if let Err(e) = sys.blkzone_range_ioctl(fd, op_cmd, sector, eff_sectors) {
                let mut m = Vec::from(dev);
                m.extend_from_slice(b": zone ioctl failed");
                emit_stderr(sys, &format_ul_warn(prog, &m, e));
                1
            } else {
                if verbose {
                    let msg = format!("{}: successful zone operation\n", String::from_utf8_lossy(dev));
                    let _ = emit_out(sys, prog, msg.as_bytes());
                }
                0
            }
        }
    };

    let _ = sys.close_fd(fd);
    rc
}

fn format_zone_line(z: &BlkZoneInfo, out: &mut Vec<u8>) {
    let line = format!(
        "  start: 0x{:09x}, len 0x{:06x}, wptr 0x{:06x} reset:{} non-seq:{}, zcond:{:2}({}) [type: {}({})]\n",
        z.start,
        z.len,
        z.wp,
        z.reset,
        z.non_seq,
        z.cond,
        zone_cond_str(z.cond),
        z.zone_type,
        zone_type_str(z.zone_type),
    );
    out.extend_from_slice(line.as_bytes());
}
