// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    format_ul_version, format_ul_warn, format_ul_warnx, ul_size_to_human,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

#[derive(Clone, Copy, PartialEq, Eq)]
enum ColId {
    Range,
    Size,
    State,
    Removable,
    Block,
    Node,
    Zones,
    Config,
    Memmap,
}

const COLS: [(&str, ColId, bool, &str); 9] = [
    ("RANGE", ColId::Range, false, "start and end address of the memory range"),
    ("SIZE", ColId::Size, true, "size of the memory range"),
    ("STATE", ColId::State, true, "online status of the memory range"),
    ("REMOVABLE", ColId::Removable, true, "memory is removable"),
    ("BLOCK", ColId::Block, true, "memory block number or blocks range"),
    ("NODE", ColId::Node, true, "numa node of memory"),
    ("ZONES", ColId::Zones, true, "valid zones for the memory range"),
    ("CONFIGURED", ColId::Config, true, "configuration status of the memory range"),
    ("MEMMAP-ON-MEMORY", ColId::Memmap, true, "memmap-on-memory status of the memory range"),
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum MemState {
    Online,
    Offline,
    GoingOffline,
    Unknown,
}

#[derive(Clone)]
struct MemBlock {
    index: u64,
    count: u64,
    state: MemState,
    removable: bool,
    node: i32,
    zones: Vec<String>,
    config: bool,
    memmap: bool,
}

fn usage(program_name: &[u8]) -> Vec<u8> {
    let prog = core::str::from_utf8(rustbox_core::diag::short_program_name(program_name))
        .unwrap_or("lsmem");
    let mut out = format!(
        concat!(
            "\nUsage:\n {prog} [options]\n\n",
            "List the ranges of available memory with their online status.\n\n",
            "Options:\n",
            " -J, --json           use JSON output format\n",
            " -P, --pairs          use key=\"value\" output format\n",
            " -a, --all            list each individual memory block\n",
            " -b, --bytes          print SIZE in bytes rather than in human readable format\n",
            " -n, --noheadings     don't print headings\n",
            " -o, --output <list>  output columns\n",
            "     --output-all     output all columns\n",
            " -r, --raw            use raw output format\n",
            " -S, --split <list>   split ranges by specified columns\n",
            " -s, --sysroot <dir>  use the specified directory as system root\n",
            "     --summary[=when] print summary information (never,always or only)\n\n",
            " -h, --help           display this help\n",
            " -V, --version        display version\n\n",
            "Available output columns:\n"
        ),
        prog = prog
    );
    for (name, _, _, help) in COLS {
        out.push_str(&format!(" {name:>10}  {help}\n"));
    }
    out.push_str("\nFor more details see lsmem(1).\n");
    out.into_bytes()
}

fn read_sys_str(sys: &dyn Sys, path: &[u8]) -> Option<String> {
    let raw = sys.read_file(path).ok()?;
    Some(core::str::from_utf8(&raw).ok()?.trim().into())
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    const OPT_OUTPUT_ALL: i32 = 256;
    const OPT_SUMMARY: i32 = 257;
    const SPECS: [OptSpec<'static>; 13] = [
        OptSpec { long: "all", short: Some(b'a'), arg_kind: OptArgKind::None, val: b'a' as i32 },
        OptSpec { long: "bytes", short: Some(b'b'), arg_kind: OptArgKind::None, val: b'b' as i32 },
        OptSpec { long: "help", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
        OptSpec { long: "json", short: Some(b'J'), arg_kind: OptArgKind::None, val: b'J' as i32 },
        OptSpec { long: "noheadings", short: Some(b'n'), arg_kind: OptArgKind::None, val: b'n' as i32 },
        OptSpec { long: "output", short: Some(b'o'), arg_kind: OptArgKind::Required, val: b'o' as i32 },
        OptSpec { long: "output-all", short: None, arg_kind: OptArgKind::None, val: OPT_OUTPUT_ALL },
        OptSpec { long: "pairs", short: Some(b'P'), arg_kind: OptArgKind::None, val: b'P' as i32 },
        OptSpec { long: "raw", short: Some(b'r'), arg_kind: OptArgKind::None, val: b'r' as i32 },
        OptSpec { long: "sysroot", short: Some(b's'), arg_kind: OptArgKind::Required, val: b's' as i32 },
        OptSpec { long: "split", short: Some(b'S'), arg_kind: OptArgKind::Required, val: b'S' as i32 },
        OptSpec { long: "version", short: Some(b'V'), arg_kind: OptArgKind::None, val: b'V' as i32 },
        OptSpec { long: "summary", short: None, arg_kind: OptArgKind::Optional, val: OPT_SUMMARY },
    ];

    let parsed = match parse_getopt_long(
        program_name,
        args,
        &SPECS,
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

    let mut json = false;
    let mut pairs = false;
    let mut raw = false;
    let mut bytes = false;
    let mut list_all = false;
    let mut noheadings = false;
    let mut sysroot: Vec<u8> = Vec::new();
    let mut splitarg: Option<Vec<u8>> = None;
    let mut outarg: Option<Vec<u8>> = None;
    let mut want_table = true;
    let mut want_summary = true;
    let mut summary_explicit = false;
    let mut cols: Vec<ColId> = Vec::new();

    for ev in &parsed.events {
        match ev {
            OptEvent::Help => {
                return if write_stdout_checked(sys, program_name, &usage(program_name), 1).is_err() {
                    1
                } else {
                    0
                };
            }
            OptEvent::Version => {
                let ver = format_ul_version(program_name);
                return if write_stdout_checked(sys, program_name, &ver, 1).is_err() { 1 } else { 0 };
            }
            OptEvent::Option { val, arg } => match *val {
                x if x == b'h' as i32 => {
                    return if write_stdout_checked(sys, program_name, &usage(program_name), 1).is_err() {
                        1
                    } else {
                        0
                    };
                }
                x if x == b'V' as i32 => {
                    let ver = format_ul_version(program_name);
                    return if write_stdout_checked(sys, program_name, &ver, 1).is_err() { 1 } else { 0 };
                }
                x if x == b'a' as i32 => list_all = true,
                x if x == b'b' as i32 => bytes = true,
                x if x == b'J' as i32 => {
                    json = true;
                    if !summary_explicit { want_summary = false; }
                }
                x if x == b'P' as i32 => {
                    pairs = true;
                    if !summary_explicit { want_summary = false; }
                }
                x if x == b'r' as i32 => {
                    raw = true;
                    if !summary_explicit { want_summary = false; }
                }
                x if x == b'n' as i32 => noheadings = true,
                x if x == b'o' as i32 => outarg = arg.as_deref().map(|v| v.to_vec()),
                OPT_OUTPUT_ALL => cols = COLS.iter().map(|c| c.1).collect(),
                x if x == b's' as i32 => sysroot = arg.as_deref().unwrap_or(b"").to_vec(),
                x if x == b'S' as i32 => splitarg = arg.as_deref().map(|v| v.to_vec()),
                OPT_SUMMARY => {
                    summary_explicit = true;
                    match arg.as_deref() {
                        Some(b"never") => {
                            want_summary = false;
                        }
                        Some(b"only") | None => {
                            want_table = false;
                            want_summary = true;
                        }
                        Some(b"always") => {
                            want_summary = true;
                        }
                        Some(_) => {
                            emit_stderr(sys, &format_ul_warnx(program_name, b"unsupported --summary argument"));
                            return 1;
                        }
                    }
                }
                _ => {}
            },
        }
    }

    if !want_table && !want_summary {
        emit_stderr(
            sys,
            &format_ul_warnx(
                program_name,
                b"options --{raw,json,pairs} and --summary=only are mutually exclusive",
            ),
        );
        return 1;
    }

    if cols.is_empty() {
        cols = Vec::from([ColId::Range, ColId::Size, ColId::State, ColId::Removable, ColId::Block]);
    }
    if let Some(ref oa) = outarg {
        let mut slice = oa.as_slice();
        if let Some(rest) = slice.strip_prefix(b"+") {
            slice = rest;
        } else {
            cols.clear();
        }
        for part in slice.split(|&b| b == b',') {
            if part.is_empty() {
                continue;
            }
            if let Some(c) = COLS.iter().find(|c| c.0.as_bytes().eq_ignore_ascii_case(part)) {
                cols.push(c.1);
            } else {
                let s = core::str::from_utf8(part).unwrap_or("");
                emit_stderr(sys, &format_ul_warnx(program_name, format!("unknown column: {s}").as_bytes()));
                return 1;
            }
        }
    }

    let mut sysmem_path = sysroot.clone();
    sysmem_path.extend_from_slice(b"/sys/devices/system/memory");
    let mut bs_path = sysmem_path.clone();
    bs_path.extend_from_slice(b"/block_size_bytes");
    let Some(bs_str) = read_sys_str(sys, &bs_path) else {
        emit_stderr(sys, &format_ul_warnx(program_name, b"This system does not support memory blocks"));
        return 1;
    };
    let Ok(block_size) = u64::from_str_radix(bs_str.trim_start_matches("0x"), 16) else {
        emit_stderr(sys, &format_ul_warnx(program_name, b"failed to read memory block size"));
        return 1;
    };

    let entries = match sys.read_dir(&sysmem_path) {
        Ok(e) => e,
        Err(errno) => {
            emit_stderr(sys, &format_ul_warn(program_name, b"Failed to read memory directory", errno));
            return 1;
        }
    };
    let mut mem_indices: Vec<u64> = entries
        .into_iter()
        .filter_map(|(e, _)| {
            let rest = e.strip_prefix(b"memory")?;
            if rest.is_empty() || !rest.iter().all(|b| b.is_ascii_digit()) {
                return None;
            }
            core::str::from_utf8(rest).ok()?.parse::<u64>().ok()
        })
        .collect();
    mem_indices.sort_unstable();

    let mut split_state = cols.contains(&ColId::State);
    let mut split_removable = cols.contains(&ColId::Removable);
    let mut split_node = cols.contains(&ColId::Node);
    let mut split_zones = cols.contains(&ColId::Zones);
    let mut split_config = cols.contains(&ColId::Config);
    let mut split_memmap = cols.contains(&ColId::Memmap);
    if let Some(ref sa) = splitarg {
        split_state = false;
        split_removable = false;
        split_node = false;
        split_zones = false;
        split_config = false;
        split_memmap = false;
        if !sa.eq_ignore_ascii_case(b"none") {
            for part in sa.split(|&b| b == b',') {
                if let Some(c) = COLS.iter().find(|c| c.0.as_bytes().eq_ignore_ascii_case(part)) {
                    match c.1 {
                        ColId::State => split_state = true,
                        ColId::Removable => split_removable = true,
                        ColId::Node => split_node = true,
                        ColId::Zones => split_zones = true,
                        ColId::Config => split_config = true,
                        ColId::Memmap => split_memmap = true,
                        _ => {}
                    }
                } else {
                    let s = core::str::from_utf8(part).unwrap_or("");
                    emit_stderr(sys, &format_ul_warnx(program_name, format!("unknown column: {s}").as_bytes()));
                    return 1;
                }
            }
        }
    }

    let mut have_nodes = false;
    let mut have_zones = false;
    let mut mem_online = 0u64;
    let mut mem_offline = 0u64;
    let mut raw_blocks: Vec<MemBlock> = Vec::with_capacity(mem_indices.len());

    for idx in mem_indices {
        let mut blk_dir = sysmem_path.clone();
        blk_dir.extend_from_slice(format!("/memory{idx}").as_bytes());
        let mut state_p = blk_dir.clone();
        state_p.extend_from_slice(b"/state");
        let state = match read_sys_str(sys, &state_p).as_deref() {
            Some("online") => MemState::Online,
            Some("offline") => MemState::Offline,
            Some("going-offline") => MemState::GoingOffline,
            _ => MemState::Unknown,
        };
        if state == MemState::Online {
            mem_online += block_size;
        } else {
            mem_offline += block_size;
        }
        let mut rem_p = blk_dir.clone();
        rem_p.extend_from_slice(b"/removable");
        let removable = read_sys_str(sys, &rem_p).as_deref() == Some("1");
        let mut zones_p = blk_dir.clone();
        zones_p.extend_from_slice(b"/valid_zones");
        let zones: Vec<String> = if let Some(zs) = read_sys_str(sys, &zones_p) {
            have_zones = true;
            zs.split_ascii_whitespace()
                .map(|z| {
                    let canon = if z.eq_ignore_ascii_case("DMA") {
                        "DMA"
                    } else if z.eq_ignore_ascii_case("DMA32") {
                        "DMA32"
                    } else if z.eq_ignore_ascii_case("Normal") {
                        "Normal"
                    } else if z.eq_ignore_ascii_case("Highmem") {
                        "Highmem"
                    } else if z.eq_ignore_ascii_case("Movable") {
                        "Movable"
                    } else if z.eq_ignore_ascii_case("Device") {
                        "Device"
                    } else if z.eq_ignore_ascii_case("None") {
                        "None"
                    } else {
                        "Unknown"
                    };
                    String::from(canon)
                })
                .collect()
        } else {
            Vec::new()
        };
        let mut node = -1i32;
        if let Ok(sub) = sys.read_dir(&blk_dir) {
            for (ent, _) in sub {
                if let Some(rest) = ent.strip_prefix(b"node") {
                    if !rest.is_empty() && rest.iter().all(|b| b.is_ascii_digit()) {
                        if let Ok(n) = core::str::from_utf8(rest).unwrap_or("").parse::<i32>() {
                            node = n;
                            have_nodes = true;
                            break;
                        }
                    }
                }
            }
        }
        raw_blocks.push(MemBlock {
            index: idx,
            count: 1,
            state,
            removable,
            node,
            zones,
            config: false,
            memmap: false,
        });
    }

    let mut blocks: Vec<MemBlock> = Vec::new();
    for blk in raw_blocks {
        let can_merge = if let Some(curr) = blocks.last() {
            !list_all
                && curr.index + curr.count == blk.index
                && (!split_state || curr.state == blk.state)
                && (!split_removable || curr.removable == blk.removable)
                && (!split_node || !have_nodes || curr.node == blk.node)
                && (!split_zones
                    || !have_zones
                    || (curr.zones == blk.zones && !curr.zones.iter().any(|z| z == "Unknown")))
                && (!split_config || curr.config == blk.config)
                && (!split_memmap || curr.memmap == blk.memmap)
        } else {
            false
        };
        if can_merge {
            if let Some(last) = blocks.last_mut() {
                last.count += 1;
            }
        } else {
            blocks.push(blk);
        }
    }

    let active_cols: Vec<ColId> = cols
        .into_iter()
        .filter(|&c| c != ColId::Config && c != ColId::Memmap)
        .collect();

    let rows: Vec<Vec<(Option<String>, Option<bool>, bool)>> = blocks
        .iter()
        .map(|b| {
            active_cols
                .iter()
                .map(|&col| match col {
                    ColId::Range => {
                        let start = b.index * block_size;
                        let sz = b.count * block_size;
                        (Some(format!("0x{start:016x}-0x{:016x}", start + sz - 1)), None, false)
                    }
                    ColId::Size => {
                        let sz = b.count * block_size;
                        if bytes {
                            (Some(format!("{sz}")), None, true)
                        } else {
                            let h = ul_size_to_human(sz, false, false, false);
                            (Some(core::str::from_utf8(&h).unwrap_or("0").into()), None, false)
                        }
                    }
                    ColId::State => {
                        let s = match b.state {
                            MemState::Online => "online",
                            MemState::Offline => "offline",
                            MemState::GoingOffline => "on->off",
                            MemState::Unknown => "?",
                        };
                        (Some(s.into()), None, false)
                    }
                    ColId::Removable => {
                        if b.state == MemState::Online {
                            let s = if b.removable { "yes" } else { "no" };
                            (Some(s.into()), Some(b.removable), false)
                        } else {
                            (None, Some(false), false)
                        }
                    }
                    ColId::Block => {
                        if b.count == 1 {
                            (Some(format!("{}", b.index)), None, false)
                        } else {
                            (Some(format!("{}-{}", b.index, b.index + b.count - 1)), None, false)
                        }
                    }
                    ColId::Node => {
                        if have_nodes {
                            (Some(format!("{}", b.node)), None, true)
                        } else {
                            (None, None, true)
                        }
                    }
                    ColId::Zones => {
                        if have_zones {
                            (Some(b.zones.join("/")), None, false)
                        } else {
                            (None, None, false)
                        }
                    }
                    _ => (None, None, false),
                })
                .collect()
        })
        .collect();

    let mut out = String::new();
    if want_table {
        if json {
            out.push_str("{\n   \"memory\": [\n");
            for (r_idx, row) in rows.iter().enumerate() {
                if r_idx == 0 { out.push_str("      {\n"); }
                for (c_idx, &col) in active_cols.iter().enumerate() {
                    let meta = COLS.iter().find(|c| c.1 == col).unwrap();
                    let key = meta.0.to_ascii_lowercase();
                    let (ref txt, bool_opt, is_num) = row[c_idx];
                    let val = if let Some(bv) = bool_opt {
                        if bv { String::from("true") } else { String::from("false") }
                    } else if let Some(t) = txt {
                        if is_num { t.clone() } else { json_escape(t) }
                    } else {
                        String::from("null")
                    };
                    out.push_str(&format!("         \"{key}\": {val}"));
                    if c_idx + 1 < active_cols.len() { out.push(','); }
                    out.push('\n');
                }
                if r_idx + 1 < rows.len() { out.push_str("      },{\n"); } else { out.push_str("      }\n"); }
            }
            out.push_str("   ]\n}\n");
        } else if pairs {
            for row in &rows {
                for (c_idx, &col) in active_cols.iter().enumerate() {
                    let meta = COLS.iter().find(|c| c.1 == col).unwrap();
                    if c_idx > 0 { out.push(' '); }
                    let s = row[c_idx].0.as_deref().unwrap_or("");
                    out.push_str(&format!("{}=\"{}\"", meta.0, s));
                }
                out.push('\n');
            }
        } else if raw {
            if !noheadings {
                for (i, &col) in active_cols.iter().enumerate() {
                    let meta = COLS.iter().find(|c| c.1 == col).unwrap();
                    if i > 0 { out.push(' '); }
                    out.push_str(meta.0);
                }
                out.push('\n');
            }
            for row in &rows {
                for (i, (val, _, _)) in row.iter().enumerate() {
                    if i > 0 { out.push(' '); }
                    if let Some(v) = val { out.push_str(v); }
                }
                out.push('\n');
            }
        } else {
            let mut widths: Vec<usize> = active_cols
                .iter()
                .map(|col| COLS.iter().find(|c| c.1 == *col).unwrap().0.len())
                .collect();
            for row in &rows {
                for (i, (val, _, _)) in row.iter().enumerate() {
                    if let Some(v) = val {
                        if v.len() > widths[i] { widths[i] = v.len(); }
                    }
                }
            }
            if !noheadings {
                let mut line = String::new();
                for (i, &col) in active_cols.iter().enumerate() {
                    let meta = COLS.iter().find(|c| c.1 == col).unwrap();
                    if i > 0 { line.push(' '); }
                    if meta.2 {
                        line.push_str(&format!("{:>w$}", meta.0, w = widths[i]));
                    } else {
                        line.push_str(&format!("{:<w$}", meta.0, w = widths[i]));
                    }
                }
                out.push_str(line.trim_end_matches(' '));
                out.push('\n');
            }
            for row in &rows {
                let mut line = String::new();
                for (i, (val, _, _)) in row.iter().enumerate() {
                    let meta = COLS.iter().find(|c| c.1 == active_cols[i]).unwrap();
                    if i > 0 { line.push(' '); }
                    let s = val.as_deref().unwrap_or("");
                    if meta.2 {
                        line.push_str(&format!("{:>w$}", s, w = widths[i]));
                    } else {
                        line.push_str(&format!("{:<w$}", s, w = widths[i]));
                    }
                }
                out.push_str(line.trim_end_matches(' '));
                out.push('\n');
            }
        }
        if want_summary {
            out.push('\n');
        }
    }

    if want_summary {
        if bytes {
            out.push_str(&format!("{:<32} {:>15}\n", "Memory block size:", block_size));
            out.push_str(&format!("{:<32} {:>15}\n", "Total online memory:", mem_online));
            out.push_str(&format!("{:<32} {:>15}\n", "Total offline memory:", mem_offline));
        } else {
            let b_s = ul_size_to_human(block_size, false, false, false);
            let on_s = ul_size_to_human(mem_online, false, false, false);
            let off_s = ul_size_to_human(mem_offline, false, false, false);
            out.push_str(&format!("{:<32} {:>5}\n", "Memory block size:", core::str::from_utf8(&b_s).unwrap_or("0")));
            out.push_str(&format!("{:<32} {:>5}\n", "Total online memory:", core::str::from_utf8(&on_s).unwrap_or("0")));
            out.push_str(&format!("{:<32} {:>5}\n", "Total offline memory:", core::str::from_utf8(&off_s).unwrap_or("0")));
        }
        let mut mm_p = sysroot;
        mm_p.extend_from_slice(b"/sys/module/memory_hotplug/parameters/memmap_on_memory");
        if let Some(v) = read_sys_str(sys, &mm_p) {
            let label = if v.starts_with('Y') { Some("yes") } else if v.starts_with('N') { Some("no") } else if v.starts_with("force") { Some("force") } else { None };
            if let Some(l) = label {
                if bytes {
                    out.push_str(&format!("{:<32} {:>15}\n", "Memmap on memory parameter:", l));
                } else {
                    out.push_str(&format!("{:<32} {:>5}\n", "Memmap on memory parameter:", l));
                }
            }
        }
    }

    if write_stdout_checked(sys, program_name, out.as_bytes(), 1).is_err() { 1 } else { 0 }
}
