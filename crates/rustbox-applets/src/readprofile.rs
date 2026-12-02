// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    bswap32, format_ul_version, format_ul_warn, format_ul_warnx, parse_ul_s64_range_or_err,
    profile_lower_half, profile_upper_half,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const DEFAULT_MAP: &[u8] = b"/boot/System.map";
const DEFAULT_PRO: &[u8] = b"/proc/profile";

const SPECS: [OptSpec<'static>; 13] = [
    OptSpec {
        long: "mapfile",
        short: Some(b'm'),
        arg_kind: OptArgKind::Required,
        val: b'm' as i32,
    },
    OptSpec {
        long: "profile",
        short: Some(b'p'),
        arg_kind: OptArgKind::Required,
        val: b'p' as i32,
    },
    OptSpec {
        long: "multiplier",
        short: Some(b'M'),
        arg_kind: OptArgKind::Required,
        val: b'M' as i32,
    },
    OptSpec {
        long: "info",
        short: Some(b'i'),
        arg_kind: OptArgKind::None,
        val: b'i' as i32,
    },
    OptSpec {
        long: "verbose",
        short: Some(b'v'),
        arg_kind: OptArgKind::None,
        val: b'v' as i32,
    },
    OptSpec {
        long: "all",
        short: Some(b'a'),
        arg_kind: OptArgKind::None,
        val: b'a' as i32,
    },
    OptSpec {
        long: "histbin",
        short: Some(b'b'),
        arg_kind: OptArgKind::None,
        val: b'b' as i32,
    },
    OptSpec {
        long: "counters",
        short: Some(b's'),
        arg_kind: OptArgKind::None,
        val: b's' as i32,
    },
    OptSpec {
        long: "reset",
        short: Some(b'r'),
        arg_kind: OptArgKind::None,
        val: b'r' as i32,
    },
    OptSpec {
        long: "no-auto",
        short: Some(b'n'),
        arg_kind: OptArgKind::None,
        val: b'n' as i32,
    },
    OptSpec {
        long: "",
        short: Some(b't'),
        arg_kind: OptArgKind::None,
        val: b't' as i32,
    },
    OptSpec {
        long: "version",
        short: Some(b'V'),
        arg_kind: OptArgKind::None,
        val: b'V' as i32,
    },
    OptSpec {
        long: "help",
        short: Some(b'h'),
        arg_kind: OptArgKind::None,
        val: b'h' as i32,
    },
];

fn boot_uname_r(sys: &dyn Sys) -> Vec<u8> {
    if let Ok(u) = sys.uname() {
        let mut out = b"/boot/System.map-".to_vec();
        out.extend_from_slice(&u.release);
        out
    } else {
        Vec::new()
    }
}

fn help_text(program_name: &[u8], sys: &dyn Sys) -> Vec<u8> {
    let short = short_program_name(program_name);
    let mapfile = boot_uname_r(sys);
    let mut out = Vec::new();
    out.extend_from_slice(b"\nUsage:\n ");
    out.extend_from_slice(short);
    out.extend_from_slice(
        b" [options]\n\nDisplay kernel profiling information.\n\nOptions:\n -m, --mapfile <mapfile>   (defaults: \"/boot/System.map\" and\n                                      \"",
    );
    out.extend_from_slice(&mapfile);
    out.extend_from_slice(
        b"\")\n -p, --profile <pro-file>  (default:  \"/proc/profile\")\n -M, --multiplier <mult>   set the profiling multiplier to <mult>\n -i, --info                print only info about the sampling step\n -v, --verbose             print verbose data\n -a, --all                 print all symbols, even if count is 0\n -b, --histbin             print individual histogram-bin counts\n -s, --counters            print individual counters within functions\n -r, --reset               reset all the counters (root only)\n -n, --no-auto             disable byte order auto-detection\n\n -h, --help                display this help\n -V, --version             display version\n\nFor more details see readprofile(8).\n",
    );
    out
}

fn parse_map_line(line: &[u8]) -> Option<(u64, &[u8], &[u8])> {
    let mut parts = line.split(|&b| b == b' ' || b == b'\t').filter(|p| !p.is_empty());
    let addr_b = parts.next()?;
    let mode_b = parts.next()?;
    let name_b = parts.next()?;
    let addr_s = core::str::from_utf8(addr_b).ok()?;
    let addr = u64::from_str_radix(addr_s, 16).ok()?;
    let mode = &mode_b[..mode_b.len().min(7)];
    let name = &name_b[..name_b.len().min(127)];
    Some((addr, mode, name))
}

fn open_map_bytes(sys: &mut dyn Sys, path: &[u8]) -> Result<Vec<u8>, i32> {
    if path.ends_with(b".gz") {
        sys.read_zcat_file(path)
    } else {
        sys.read_file(path)
    }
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

    let mut pro_file: Vec<u8> = DEFAULT_PRO.to_vec();
    let mut map_file: Vec<u8> = DEFAULT_MAP.to_vec();
    let mut map_custom = false;
    let mut has_mult = false;
    let mut multiplier: i32 = 0;
    let mut opt_reset = false;
    let mut opt_info = false;
    let mut opt_native = false;
    let mut opt_all = false;
    let mut opt_bins = false;
    let mut opt_sub = false;
    let mut opt_verbose = false;
    let mut opt_terse = false;

    for ev in &parsed.events {
        match *ev {
            OptEvent::Help => {
                let text = help_text(program_name, sys);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(c) => c,
                };
            }
            OptEvent::Version => {
                let text = format_ul_version(program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(c) => c,
                };
            }
            OptEvent::Option { val, arg } => match val {
                x if x == b'h' as i32 => {
                    let text = help_text(program_name, sys);
                    return match write_stdout_checked(sys, program_name, &text, 1) {
                        Ok(()) => 0,
                        Err(c) => c,
                    };
                }
                x if x == b'V' as i32 => {
                    let text = format_ul_version(program_name);
                    return match write_stdout_checked(sys, program_name, &text, 1) {
                        Ok(()) => 0,
                        Err(c) => c,
                    };
                }
                x if x == b'm' as i32 => {
                    map_file = arg.unwrap_or_default().to_vec();
                    map_custom = true;
                }
                x if x == b'p' as i32 => pro_file = arg.unwrap_or_default().to_vec(),
                x if x == b'M' as i32 => {
                    match parse_ul_s64_range_or_err(
                        program_name,
                        arg.unwrap_or_default(),
                        b"failed to parse multiplier",
                        i64::MIN,
                        i64::MAX,
                    ) {
                        Ok(v) => {
                            multiplier = v as i32;
                            has_mult = true;
                        }
                        Err(e) => {
                            emit_stderr(sys, &e);
                            return 1;
                        }
                    }
                }
                x if x == b'i' as i32 => opt_info = true,
                x if x == b'v' as i32 => opt_verbose = true,
                x if x == b'a' as i32 => opt_all = true,
                x if x == b'b' as i32 => opt_bins = true,
                x if x == b's' as i32 => opt_sub = true,
                x if x == b'r' as i32 => opt_reset = true,
                x if x == b'n' as i32 => opt_native = true,
                x if x == b't' as i32 => opt_terse = true,
                _ => return 1,
            },
        }
    }

    if opt_reset || has_mult {
        let _ = sys.setuid(0);
        let fd = match sys.open_wr_only_existing(DEFAULT_PRO) {
            Ok(fd) => fd,
            Err(errno) => {
                emit_stderr(sys, &format_ul_warn(program_name, DEFAULT_PRO, errno));
                return 1;
            }
        };
        let bytes = multiplier.to_ne_bytes();
        let slice = if has_mult { &bytes[..] } else { &[0u8][..] };
        if let Err(errno) = sys.write_fd(fd, slice) {
            let _ = sys.close_fd(fd);
            let mut msg = b"error writing ".to_vec();
            msg.extend_from_slice(DEFAULT_PRO);
            emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
            return 1;
        }
        let _ = sys.close_fd(fd);
        return 0;
    }

    let raw_pro = match sys.read_file(&pro_file) {
        Ok(b) => b,
        Err(errno) => {
            emit_stderr(sys, &format_ul_warn(program_name, &pro_file, errno));
            return 1;
        }
    };
    if raw_pro.is_empty() {
        let mut msg = pro_file.clone();
        msg.extend_from_slice(b": input file is empty");
        emit_stderr(sys, &format_ul_warnx(program_name, &msg));
        return 1;
    }

    let mut buf: Vec<u32> = raw_pro
        .chunks_exact(4)
        .map(|c| u32::from_ne_bytes([c[0], c[1], c[2], c[3]]))
        .collect();
    if buf.is_empty() {
        return 1;
    }

    if !opt_native {
        let mut big = 0i32;
        let mut small = 0i32;
        for &val in buf.iter().skip(1) {
            if profile_upper_half(val) {
                big += 1;
            }
            if profile_lower_half(val) {
                small += 1;
            }
        }
        if big > small {
            emit_stderr(
                sys,
                &format_ul_warnx(
                    program_name,
                    b"Assuming reversed byte order. Use -n to force native byte order.",
                ),
            );
            for val in &mut buf {
                *val = bswap32(*val);
            }
        }
    }

    let step = buf[0];
    if opt_info {
        let msg = if opt_terse {
            format!("{step}\n")
        } else {
            format!("Sampling_step: {step}\n")
        };
        return match write_stdout_checked(sys, program_name, msg.as_bytes(), 1) {
            Ok(()) => 0,
            Err(c) => c,
        };
    }

    let map_bytes = match open_map_bytes(sys, &map_file) {
        Ok(b) => b,
        Err(errno) => {
            if !map_custom {
                let alt = boot_uname_r(sys);
                match open_map_bytes(sys, &alt) {
                    Ok(b) => {
                        map_file = alt;
                        b
                    }
                    Err(e2) => {
                        emit_stderr(sys, &format_ul_warn(program_name, &alt, e2));
                        return 1;
                    }
                }
            } else {
                emit_stderr(sys, &format_ul_warn(program_name, &map_file, errno));
                return 1;
            }
        }
    };

    let mut lines = map_bytes.split(|&b| b == b'\n').peekable();
    let mut maplineno = 1i32;
    let mut add0: u64 = 0;
    let mut fn_add: u64 = 0;
    let mut fn_name: Vec<u8> = Vec::new();

    while let Some(raw_line) = lines.next() {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if line.is_empty() && lines.peek().is_none() {
            break;
        }
        let Some((addr, _, name)) = parse_map_line(line) else {
            let m = core::str::from_utf8(&map_file).unwrap_or("System.map");
            let msg = format!("{m}({maplineno}): wrong map line");
            emit_stderr(sys, &format_ul_warnx(program_name, msg.as_bytes()));
            return 1;
        };
        if name == b"_stext" || name == b"__stext" {
            add0 = addr;
            fn_add = addr;
            fn_name = name.to_vec();
            break;
        }
        maplineno += 1;
    }

    if add0 == 0 {
        let m = core::str::from_utf8(&map_file).unwrap_or("System.map");
        let msg = format!("can't find \"_stext\" in {m}");
        emit_stderr(sys, &format_ul_warnx(program_name, msg.as_bytes()));
        return 1;
    }

    let mut out = Vec::new();
    let mut total = 0u32;
    let mut indx = 1usize;

    while let Some(raw_line) = lines.next() {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if line.is_empty() && lines.peek().is_none() {
            break;
        }
        let Some((next_add, mode, next_name)) = parse_map_line(line) else {
            let m = core::str::from_utf8(&map_file).unwrap_or("System.map");
            let msg = format!("{m}({maplineno}): wrong map line");
            emit_stderr(sys, &format_ul_warnx(program_name, msg.as_bytes()));
            return 1;
        };
        let mut done = false;
        if next_name == b"_etext" || next_name == b"__etext" {
            done = true;
        } else {
            let m0 = mode.first().copied().unwrap_or(0);
            if (m0 == b'A' || m0 == b'?') && (total == 0 || next_name == b"__init_end") {
                continue;
            }
            if !matches!(m0, b'T' | b't' | b'W' | b'w') {
                break;
            }
        }

        if indx >= buf.len() {
            emit_stderr(
                sys,
                &format_ul_warnx(program_name, b"profile address out of range. Wrong map file?"),
            );
            return 1;
        }

        let mut this = 0u32;
        let mut header_printed = false;
        let step_u64 = u64::from(step);
        while step_u64 > 0 && (indx as u64) < (next_add.saturating_sub(add0)) / step_u64 {
            if opt_bins && (buf[indx] != 0 || opt_all) {
                if !header_printed {
                    out.extend_from_slice(&fn_name);
                    out.extend_from_slice(b":\n");
                    header_printed = true;
                }
                let addr = ((indx as u64 - 1) * step_u64) + add0;
                out.extend_from_slice(format!("\t{addr:x}\t{}\n", buf[indx]).as_bytes());
            }
            this = this.saturating_add(buf[indx]);
            indx += 1;
            if indx >= buf.len() {
                break;
            }
        }
        total = total.saturating_add(this);

        let fn_len = next_add.saturating_sub(fn_add);
        if opt_bins {
            if opt_verbose || this > 0 {
                out.extend_from_slice(format!("  total\t\t\t\t{this}\n").as_bytes());
            }
        } else if (this != 0 || opt_all) && fn_len != 0 {
            let fns = core::str::from_utf8(&fn_name).unwrap_or("?");
            let ratio = f64::from(this) / (fn_len as f64);
            if opt_verbose {
                out.extend_from_slice(
                    format!("{fn_add:016x} {fns:<40} {this:6} {ratio:8.4}\n").as_bytes(),
                );
            } else {
                out.extend_from_slice(format!("{this:6} {fns:<40} {ratio:8.4}\n").as_bytes());
            }
            if opt_sub && step_u64 > 0 {
                let start_s = (fn_add.saturating_sub(add0)) / step_u64 + 1;
                let end_s = (next_add.saturating_sub(add0)) / step_u64;
                for scan in start_s..end_s {
                    if let Some(&val) = buf.get(scan as usize) {
                        let addr = (scan - 1) * step_u64 + add0;
                        let off = addr.saturating_sub(fn_add);
                        out.extend_from_slice(
                            format!("\t0x{addr:x}\t{fns}+0x{off:x}\t{val}\n").as_bytes(),
                        );
                    }
                }
            }
        }

        fn_add = next_add;
        fn_name = next_name.to_vec();
        maplineno += 1;
        if done {
            break;
        }
    }

    let unknown = buf[buf.len() - 1];
    out.extend_from_slice(format!("{unknown:6} *unknown*\n").as_bytes());
    let rep = if fn_add > add0 {
        f64::from(total) / ((fn_add - add0) as f64)
    } else {
        0.0
    };
    if opt_verbose {
        out.extend_from_slice(format!("{:016x} {:<40} {total:6} {rep:8.4}\n", 0, "total").as_bytes());
    } else {
        out.extend_from_slice(format!("{total:6} {:<40} {rep:8.4}\n", "total").as_bytes());
    }

    match write_stdout_checked(sys, program_name, &out, 1) {
        Ok(()) => 0,
        Err(c) => c,
    }
}
