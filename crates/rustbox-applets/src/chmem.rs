// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    format_ul_exclusive_err, format_ul_try_help, format_ul_version, format_ul_warn,
    format_ul_warnx, parse_ul_size_or_err, parse_ul_u64_or_err, ul_size_to_human,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const CHMEM_EXIT_SOMEOK: i32 = 64;
const PATH_SYS_MEMORY: &str = "/sys/devices/system/memory";
const PATH_SYS_MEMCONFIG: &str = "/sys/firmware/memory";

const ZONE_NAMES: [&str; 6] = ["DMA", "DMA32", "Normal", "Highmem", "Movable", "Device"];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Cmd {
    Enable,
    Disable,
    Configure,
    Deconfigure,
}

const SPECS: [OptSpec<'static>; 10] = [
    OptSpec {
        long: "blocks",
        short: Some(b'b'),
        arg_kind: OptArgKind::None,
        val: b'b' as i32,
    },
    OptSpec {
        long: "disable",
        short: Some(b'd'),
        arg_kind: OptArgKind::None,
        val: b'd' as i32,
    },
    OptSpec {
        long: "enable",
        short: Some(b'e'),
        arg_kind: OptArgKind::None,
        val: b'e' as i32,
    },
    OptSpec {
        long: "help",
        short: Some(b'h'),
        arg_kind: OptArgKind::None,
        val: b'h' as i32,
    },
    OptSpec {
        long: "verbose",
        short: Some(b'v'),
        arg_kind: OptArgKind::None,
        val: b'v' as i32,
    },
    OptSpec {
        long: "version",
        short: Some(b'V'),
        arg_kind: OptArgKind::None,
        val: b'V' as i32,
    },
    OptSpec {
        long: "zone",
        short: Some(b'z'),
        arg_kind: OptArgKind::Required,
        val: b'z' as i32,
    },
    OptSpec {
        long: "configure",
        short: Some(b'c'),
        arg_kind: OptArgKind::None,
        val: b'c' as i32,
    },
    OptSpec {
        long: "deconfigure",
        short: Some(b'g'),
        arg_kind: OptArgKind::None,
        val: b'g' as i32,
    },
    OptSpec {
        long: "memmap-on-memory",
        short: Some(b'm'),
        arg_kind: OptArgKind::Required,
        val: b'm' as i32,
    },
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let short = short_program_name(program_name);
    let mut out = Vec::new();
    out.extend_from_slice(b"\nUsage:\n ");
    out.extend_from_slice(short);
    out.extend_from_slice(
        b" [options] [SIZE|RANGE|BLOCKRANGE]\n\nSet a particular size or range of memory online or offline.\n\nOptions:\n -e, --enable       enable memory\n -d, --disable      disable memory\n -b, --blocks       use memory blocks\n -z, --zone <name>  select memory zone (see below)\n -c, --configure    configure range\n -g, --deconfigure  deconfigure range\n -m, --memmap-on-memory select memmap-on-memory\n -v, --verbose      verbose output\n -h, --help         display this help\n -V, --version      display version\n\nSupported zones:\n DMA\n DMA32\n Normal\n Highmem\n Movable\n Device\n\nFor more details see chmem(8).\n",
    );
    out
}

fn long_name_for(ch: u8) -> &'static [u8] {
    for sp in &SPECS {
        if sp.short == Some(ch) {
            return sp.long.as_bytes();
        }
    }
    b""
}

fn parse_hex_u64(program_name: &[u8], arg: &[u8], errmsg: &[u8]) -> Result<u64, Vec<u8>> {
    let body = arg
        .strip_prefix(b"0x")
        .or_else(|| arg.strip_prefix(b"0X"))
        .unwrap_or(arg);
    if body.is_empty() || !body.iter().all(|b| b.is_ascii_hexdigit()) {
        let msg = format!("{}: '{}'", String::from_utf8_lossy(errmsg), String::from_utf8_lossy(arg));
        return Err(format_ul_warnx(program_name, msg.as_bytes()));
    }
    let s = core::str::from_utf8(body).unwrap_or("");
    u64::from_str_radix(s, 16).map_err(|_| {
        let msg = format!("{}: '{}'", String::from_utf8_lossy(errmsg), String::from_utf8_lossy(arg));
        format_ul_warnx(program_name, msg.as_bytes())
    })
}

fn read_mem_dirs(base: &str, sys: &dyn Sys) -> Result<Vec<(u64, String)>, i32> {
    let entries = sys.read_dir(base.as_bytes())?;
    let mut out = Vec::new();
    for (name, _) in entries {
        if let Some(rest) = name.strip_prefix(b"memory") {
            if !rest.is_empty() && rest.iter().all(|b| b.is_ascii_digit()) {
                if let Ok(s) = core::str::from_utf8(rest) {
                    if let Ok(idx) = s.parse::<u64>() {
                        out.push((idx, format!("memory{s}")));
                    }
                }
            }
        }
    }
    out.sort_by_key(|(idx, _)| *idx);
    if out.is_empty() {
        return Err(2);
    }
    Ok(out)
}

fn write_sysfs_str(path: &str, val: &str, sys: &mut dyn Sys) -> Result<(), i32> {
    let fd = sys.open_write_target(path.as_bytes(), false)?;
    let res = sys.write_fd(fd, val.as_bytes());
    let _ = sys.close_fd(fd);
    res
}

fn idxtostr(idx: u64, block_size: u64) -> String {
    let start = idx.wrapping_mul(block_size);
    let end = start.wrapping_add(block_size).saturating_sub(1);
    format!("Memory Block {idx} (0x{start:016x}-0x{end:016x})")
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
    let parsed = match parse_getopt_long(
        program_name,
        args,
        &SPECS,
        GetoptMode::Permute,
        is_posixly_correct(sys),
        locale,
    ) {
        Ok(p) => p,
        Err(err) => {
            emit_stderr(sys, &err.stderr);
            return 1;
        }
    };

    let mut cmd: Option<Cmd> = None;
    let mut use_blocks = false;
    let mut verbose = false;
    let mut zone: Option<&[u8]> = None;
    let mut memmap: i32 = -1;
    let mut g1: Option<u8> = None;
    let mut g2: Option<u8> = None;

    let check_excl = |ch: u8, slot: &mut Option<u8>, sys: &mut dyn Sys| -> bool {
        if let Some(prev) = *slot {
            if prev != ch {
                let (a, b) = if prev < ch { (prev, ch) } else { (ch, prev) };
                emit_stderr(
                    sys,
                    &format_ul_exclusive_err(program_name, long_name_for(a), long_name_for(b)),
                );
                return false;
            }
        }
        *slot = Some(ch);
        true
    };

    for ev in &parsed.events {
        match *ev {
            OptEvent::Help => {
                let text = help_text(program_name);
                return if write_stdout_checked(sys, program_name, &text, 1).is_ok() {
                    0
                } else {
                    1
                };
            }
            OptEvent::Version => {
                let text = format_ul_version(program_name);
                return if write_stdout_checked(sys, program_name, &text, 1).is_ok() {
                    0
                } else {
                    1
                };
            }
            OptEvent::Option { val, arg } => match val {
                x if x == b'h' as i32 => {
                    let text = help_text(program_name);
                    return if write_stdout_checked(sys, program_name, &text, 1).is_ok() {
                        0
                    } else {
                        1
                    };
                }
                x if x == b'V' as i32 => {
                    let text = format_ul_version(program_name);
                    return if write_stdout_checked(sys, program_name, &text, 1).is_ok() {
                        0
                    } else {
                        1
                    };
                }
                x if x == b'd' as i32 => {
                    if !check_excl(b'd', &mut g1, sys) || !check_excl(b'd', &mut g2, sys) {
                        return 1;
                    }
                    cmd = Some(Cmd::Disable);
                }
                x if x == b'e' as i32 => {
                    if !check_excl(b'e', &mut g1, sys) || !check_excl(b'e', &mut g2, sys) {
                        return 1;
                    }
                    cmd = Some(Cmd::Enable);
                }
                x if x == b'b' as i32 => use_blocks = true,
                x if x == b'v' as i32 => verbose = true,
                x if x == b'z' as i32 => zone = arg,
                x if x == b'c' as i32 => {
                    if !check_excl(b'c', &mut g2, sys) {
                        return 1;
                    }
                    cmd = Some(Cmd::Configure);
                }
                x if x == b'g' as i32 => {
                    if !check_excl(b'g', &mut g1, sys) || !check_excl(b'g', &mut g2, sys) {
                        return 1;
                    }
                    cmd = Some(Cmd::Deconfigure);
                }
                x if x == b'm' as i32 => {
                    if !check_excl(b'm', &mut g1, sys) {
                        return 1;
                    }
                    let s = core::str::from_utf8(arg.unwrap_or_default()).unwrap_or("0");
                    memmap = s.trim().parse::<i32>().unwrap_or(0);
                }
                _ => return 1,
            },
        }
    }

    let dirs = match read_mem_dirs(PATH_SYS_MEMORY, sys) {
        Ok(d) => d,
        Err(errno) => {
            let msg = format!("Failed to read {PATH_SYS_MEMORY}");
            emit_stderr(sys, &format_ul_warn(program_name, msg.as_bytes(), errno));
            return 1;
        }
    };
    let block_size = match sys.read_file(format!("{PATH_SYS_MEMORY}/block_size_bytes").as_bytes()) {
        Ok(raw) => {
            let s = core::str::from_utf8(&raw).unwrap_or("").trim();
            let Ok(bs) = u64::from_str_radix(s, 16) else {
                let msg = format!("Failed to read {PATH_SYS_MEMORY}");
                emit_stderr(sys, &format_ul_warnx(program_name, msg.as_bytes()));
                return 1;
            };
            bs.max(1)
        }
        Err(errno) => {
            let msg = format!("Failed to read {PATH_SYS_MEMORY}");
            emit_stderr(sys, &format_ul_warn(program_name, msg.as_bytes(), errno));
            return 1;
        }
    };
    let have_memconfig = sys.euidaccess(format!("{PATH_SYS_MEMCONFIG}/memory0").as_bytes(), 0).is_ok();
    let memconfig_dirs = if have_memconfig {
        match read_mem_dirs(PATH_SYS_MEMCONFIG, sys) {
            Ok(d) => Some(d),
            Err(errno) => {
                let msg = format!("Failed to read {PATH_SYS_MEMCONFIG}");
                emit_stderr(sys, &format_ul_warn(program_name, msg.as_bytes(), errno));
                return 1;
            }
        }
    } else {
        None
    };

    if args.is_empty() || parsed.operands.len() != 1 || cmd.is_none() {
        emit_stderr(sys, &format_ul_warnx(program_name, b"bad usage"));
        emit_stderr(sys, &format_ul_try_help(program_name));
        return 1;
    }
    let cmd = cmd.unwrap();
    let param = parsed.operands[0];

    let parts: Vec<&[u8]> = param.split(|&b| b == b'-').collect();
    if parts.is_empty() || parts.len() > 2 {
        let msg = format!("Invalid parameter: {}", String::from_utf8_lossy(param));
        emit_stderr(sys, &format_ul_warnx(program_name, msg.as_bytes()));
        return 1;
    }

    let mut is_size = false;
    let mut size_blocks = 0u64;
    let mut start_blk = 0u64;
    let mut end_blk = 0u64;

    if parts.len() == 1 {
        let single = parts[0];
        if use_blocks {
            match parse_ul_u64_or_err(program_name, single, b"Failed to parse block number") {
                Ok(b) => {
                    start_blk = b;
                    end_blk = b;
                }
                Err(e) => {
                    emit_stderr(sys, &e);
                    return 1;
                }
            }
        } else {
            is_size = true;
            let mut sz = match parse_ul_size_or_err(program_name, single, b"Failed to parse size") {
                Ok(v) => v,
                Err(e) => {
                    emit_stderr(sys, &e);
                    return 1;
                }
            };
            if single.last().is_some_and(|b| b.is_ascii_digit()) {
                sz = sz.saturating_mul(1024 * 1024);
            }
            if sz % block_size != 0 {
                let h = ul_size_to_human(block_size, false, false, false);
                let msg = format!(
                    "Size must be aligned to memory block size ({})",
                    String::from_utf8_lossy(&h)
                );
                emit_stderr(sys, &format_ul_warnx(program_name, msg.as_bytes()));
                return 1;
            }
            size_blocks = sz / block_size;
        }
    } else {
        let s = parts[0];
        let e = parts[1];
        if s.is_empty() || e.is_empty() {
            emit_stderr(sys, &format_ul_warnx(program_name, b"Invalid range"));
            return 1;
        }
        if use_blocks {
            match parse_ul_u64_or_err(program_name, s, b"Failed to parse start") {
                Ok(v) => start_blk = v,
                Err(err) => {
                    emit_stderr(sys, &err);
                    return 1;
                }
            }
            match parse_ul_u64_or_err(program_name, e, b"Failed to parse end") {
                Ok(v) => end_blk = v,
                Err(err) => {
                    emit_stderr(sys, &err);
                    return 1;
                }
            }
        } else {
            if s.len() < 2 || s[1] != b'x' {
                let msg = format!("Invalid start address format: {}", String::from_utf8_lossy(s));
                emit_stderr(sys, &format_ul_warnx(program_name, msg.as_bytes()));
                return 1;
            }
            if e.len() < 2 || e[1] != b'x' {
                let msg = format!("Invalid end address format: {}", String::from_utf8_lossy(e));
                emit_stderr(sys, &format_ul_warnx(program_name, msg.as_bytes()));
                return 1;
            }
            let sa = match parse_hex_u64(program_name, s, b"Failed to parse start address") {
                Ok(v) => v,
                Err(err) => {
                    emit_stderr(sys, &err);
                    return 1;
                }
            };
            let ea = match parse_hex_u64(program_name, e, b"Failed to parse end address") {
                Ok(v) => v,
                Err(err) => {
                    emit_stderr(sys, &err);
                    return 1;
                }
            };
            if sa % block_size != 0 || ea.wrapping_add(1) % block_size != 0 {
                let h = ul_size_to_human(block_size, false, false, false);
                let msg = format!(
                    "Start address and (end address + 1) must be aligned to memory block size ({})",
                    String::from_utf8_lossy(&h)
                );
                emit_stderr(sys, &format_ul_warnx(program_name, msg.as_bytes()));
                return 1;
            }
            start_blk = sa / block_size;
            end_blk = ea / block_size;
        }
        if start_blk > end_blk {
            let msg = format!("Invalid range: {}", String::from_utf8_lossy(param));
            emit_stderr(sys, &format_ul_warnx(program_name, msg.as_bytes()));
            return 1;
        }
    }

    let have_zones = sys.euidaccess(format!("{PATH_SYS_MEMORY}/memory0/valid_zones").as_bytes(), 0).is_ok();
    let mut zone_id: Option<usize> = None;
    if let Some(z) = zone {
        if !have_zones {
            emit_stderr(
                sys,
                &format_ul_warnx(program_name, b"zone ignored, no valid_zones sysfs attribute present"),
            );
        } else {
            let found = ZONE_NAMES
                .iter()
                .position(|zn| zn.as_bytes().eq_ignore_ascii_case(z));
            if let Some(id) = found {
                zone_id = Some(id);
            } else {
                let msg = format!("unknown memory zone: {}", String::from_utf8_lossy(z));
                emit_stderr(sys, &format_ul_warnx(program_name, msg.as_bytes()));
                emit_stderr(sys, &format_ul_try_help(program_name));
                return 1;
            }
        }
    }

    if matches!(cmd, Cmd::Configure | Cmd::Deconfigure) && !have_memconfig {
        let msg = if cmd == Cmd::Configure {
            b"Cannot configure. Use -e instead.\n".as_slice()
        } else {
            b"Cannot deconfigure. Use -d instead.\n"
        };
        let _ = write_stdout_checked(sys, program_name, msg, 1);
        return 1;
    }

    let active_dirs = memconfig_dirs.as_ref().unwrap_or(&dirs);
    let _ = memmap;

    let rc = if is_size {
        let mut todo = size_blocks;
        let enable = matches!(cmd, Cmd::Enable | Cmd::Configure);
        let base_onoff = if enable {
            match zone_id {
                Some(4) => "online_movable",
                Some(_) => "online_kernel",
                None => "online",
            }
        } else {
            "offline"
        };
        let iter_dirs: Vec<(u64, String)> = if enable {
            active_dirs.clone()
        } else {
            active_dirs.iter().cloned().rev().collect()
        };
        for (idx, name) in iter_dirs {
            if todo == 0 {
                break;
            }
            if matches!(cmd, Cmd::Configure | Cmd::Deconfigure) {
                let cfg_path = format!("{PATH_SYS_MEMCONFIG}/{name}/config");
                if write_sysfs_str(&cfg_path, if cmd == Cmd::Configure { "1" } else { "0" }, sys).is_ok() {
                    todo -= 1;
                }
                continue;
            }
            let st_path = format!("{PATH_SYS_MEMORY}/{name}/state");
            if let Ok(state_bytes) = sys.read_file(st_path.as_bytes()) {
                let state = core::str::from_utf8(&state_bytes).unwrap_or("");
                if state.starts_with(&base_onoff[..6]) {
                    continue;
                }
            } else if !enable {
                continue;
            }
            let mut onoff = base_onoff;
            if have_zones {
                let vz_path = format!("{PATH_SYS_MEMORY}/{name}/valid_zones");
                let vz = sys.read_file(vz_path.as_bytes()).unwrap_or_default();
                let vz_s = core::str::from_utf8(&vz).unwrap_or("");
                if let Some(zid) = zone_id {
                    let zn = ZONE_NAMES[zid];
                    if enable && !vz_s.to_ascii_lowercase().contains(&zn.to_ascii_lowercase()) {
                        continue;
                    }
                    if !enable && !vz_s.to_ascii_lowercase().starts_with(&zn.to_ascii_lowercase()) {
                        continue;
                    }
                } else if enable {
                    onoff = if vz_s.to_ascii_lowercase().contains("movable") {
                        "online_movable"
                    } else {
                        "online"
                    };
                }
            }
            let label = idxtostr(idx, block_size);
            match write_sysfs_str(&st_path, onoff, sys) {
                Ok(()) => {
                    if verbose {
                        let msg = format!("{label} {}\n", if enable { "enabled" } else { "disabled" });
                        let _ = sys.write_stdout(msg.as_bytes());
                    }
                    todo -= 1;
                }
                Err(_) => {
                    if verbose {
                        let msg = format!("{label} {} failed\n", if enable { "enable" } else { "disable" });
                        let _ = sys.write_stdout(msg.as_bytes());
                    }
                }
            }
        }
        if todo != 0 {
            let done_bytes = (size_blocks - todo).saturating_mul(block_size);
            let h = ul_size_to_human(done_bytes, false, false, false);
            let msg = format!(
                "Could only {} {} of memory",
                if enable { "enable" } else { "disable" },
                String::from_utf8_lossy(&h)
            );
            emit_stderr(sys, &format_ul_warnx(program_name, msg.as_bytes()));
        }
        if todo == 0 {
            0
        } else if todo == size_blocks {
            -1
        } else {
            1
        }
    } else {
        let total = end_blk - start_blk + 1;
        let mut todo = total;
        let enable = matches!(cmd, Cmd::Enable | Cmd::Configure);
        let base_onoff = if enable {
            match zone_id {
                Some(4) => "online_movable",
                Some(_) => "online_kernel",
                None => "online",
            }
        } else {
            "offline"
        };
        for (idx, name) in active_dirs {
            if *idx < start_blk {
                continue;
            }
            if *idx > end_blk {
                break;
            }
            let label = idxtostr(*idx, block_size);
            if matches!(cmd, Cmd::Configure | Cmd::Deconfigure) {
                let cfg_path = format!("{PATH_SYS_MEMCONFIG}/{name}/config");
                if write_sysfs_str(&cfg_path, if cmd == Cmd::Configure { "1" } else { "0" }, sys).is_ok() {
                    todo -= 1;
                }
                continue;
            }
            let st_path = format!("{PATH_SYS_MEMORY}/{name}/state");
            if let Ok(state_bytes) = sys.read_file(st_path.as_bytes()) {
                let state = core::str::from_utf8(&state_bytes).unwrap_or("");
                if state.starts_with(&base_onoff[..6]) {
                    if verbose {
                        let msg = format!("{label} already {}\n", if enable { "enabled" } else { "disabled" });
                        let _ = sys.write_stdout(msg.as_bytes());
                    }
                    todo -= 1;
                    continue;
                }
            } else if !enable {
                if verbose {
                    let msg = format!("{label} already disabled\n");
                    let _ = sys.write_stdout(msg.as_bytes());
                }
                todo -= 1;
                continue;
            }
            let mut onoff = base_onoff;
            if have_zones {
                let vz_path = format!("{PATH_SYS_MEMORY}/{name}/valid_zones");
                let vz = sys.read_file(vz_path.as_bytes()).unwrap_or_default();
                let vz_s = core::str::from_utf8(&vz).unwrap_or("");
                if let Some(zid) = zone_id {
                    let zn = ZONE_NAMES[zid];
                    if enable && !vz_s.to_ascii_lowercase().contains(&zn.to_ascii_lowercase()) {
                        let msg = format!("{label} enable failed: Zone mismatch");
                        emit_stderr(sys, &format_ul_warnx(program_name, msg.as_bytes()));
                        continue;
                    }
                    if !enable && !vz_s.to_ascii_lowercase().starts_with(&zn.to_ascii_lowercase()) {
                        let msg = format!("{label} disable failed: Zone mismatch");
                        emit_stderr(sys, &format_ul_warnx(program_name, msg.as_bytes()));
                        continue;
                    }
                } else if enable {
                    onoff = if vz_s.to_ascii_lowercase().contains("movable") {
                        "online_movable"
                    } else {
                        "online"
                    };
                }
            }
            match write_sysfs_str(&st_path, onoff, sys) {
                Ok(()) => {
                    if verbose {
                        let msg = format!("{label} {}\n", if enable { "enabled" } else { "disabled" });
                        let _ = sys.write_stdout(msg.as_bytes());
                    }
                    todo -= 1;
                }
                Err(errno) => {
                    let msg = format!("{label} {} failed", if enable { "enable" } else { "disable" });
                    emit_stderr(sys, &format_ul_warn(program_name, msg.as_bytes(), errno));
                }
            }
        }
        if todo == 0 {
            0
        } else if todo == total {
            -1
        } else {
            1
        }
    };

    let _ = sys.flush_stdout();
    if rc == 0 {
        0
    } else if rc < 0 {
        1
    } else {
        CHMEM_EXIT_SOMEOK
    }
}
