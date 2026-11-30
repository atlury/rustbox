// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::collections::BTreeMap;
use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    cpulist_create, cpulist_parse, cpumask_create, format_ul_version, scols_column_width,
    ul_size_to_human,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const SPECS: [OptSpec<'static>; 20] = [
    OptSpec { long: "all", short: Some(b'a'), arg_kind: OptArgKind::None, val: b'a' as i32 },
    OptSpec { long: "online", short: Some(b'b'), arg_kind: OptArgKind::None, val: b'b' as i32 },
    OptSpec { long: "bytes", short: Some(b'B'), arg_kind: OptArgKind::None, val: b'B' as i32 },
    OptSpec { long: "caches", short: Some(b'C'), arg_kind: OptArgKind::Optional, val: b'C' as i32 },
    OptSpec { long: "offline", short: Some(b'c'), arg_kind: OptArgKind::None, val: b'c' as i32 },
    OptSpec { long: "json", short: Some(b'J'), arg_kind: OptArgKind::None, val: b'J' as i32 },
    OptSpec { long: "extended", short: Some(b'e'), arg_kind: OptArgKind::Optional, val: b'e' as i32 },
    OptSpec { long: "parse", short: Some(b'p'), arg_kind: OptArgKind::Optional, val: b'p' as i32 },
    OptSpec { long: "raw", short: Some(b'r'), arg_kind: OptArgKind::None, val: b'r' as i32 },
    OptSpec { long: "sysroot", short: Some(b's'), arg_kind: OptArgKind::Required, val: b's' as i32 },
    OptSpec { long: "hex", short: Some(b'x'), arg_kind: OptArgKind::None, val: b'x' as i32 },
    OptSpec { long: "annotate", short: None, arg_kind: OptArgKind::Optional, val: 256 },
    OptSpec { long: "physical", short: Some(b'y'), arg_kind: OptArgKind::None, val: b'y' as i32 },
    OptSpec { long: "hierarchic", short: None, arg_kind: OptArgKind::Optional, val: 257 },
    OptSpec { long: "output-all", short: None, arg_kind: OptArgKind::None, val: 258 },
    OptSpec { long: "arm-id", short: None, arg_kind: OptArgKind::Optional, val: 259 },
    OptSpec { long: "arm-model", short: None, arg_kind: OptArgKind::Required, val: 260 },
    OptSpec { long: "list-columns", short: Some(b'H'), arg_kind: OptArgKind::None, val: b'H' as i32 },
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
        "\nUsage:\n {p} [options]\n\nDisplay information about the CPU architecture.\n\nOptions:\n -a, --all               print both online and offline CPUs (default for -e)\n -b, --online            print online CPUs only (default for -p)\n -B, --bytes             print sizes in bytes rather than in human readable format\n -C, --caches[=<list>]   info about caches in extended readable format\n -c, --offline           print offline CPUs only\n -J, --json              use JSON for default or extended format\n -e, --extended[=<list>] print out an extended readable format\n -p, --parse[=<list>]    print out a parsable format\n -r, --raw               use raw output format (for -e, -p and -C)\n -s, --sysroot <dir>     use specified directory as system root\n -x, --hex               print hexadecimal masks rather than lists of CPUs\n     --annotate[=<when>] annotate columns with a tooltip (always|never|auto)\n -y, --physical          print physical instead of logical IDs\n     --hierarchic[=when] use subsections in summary (auto, never, always)\n     --output-all        print all available columns for -e, -p or -C\n     --arm-id[=<id>]     print the known ARM implementers and their names. If an id is given, print all the cores for that implementer.\n     --arm-model <id>    print the name of the given ARM implementer and model. Requires --arm-id=<id>.\n\n -H, --list-columns      list the available columns\n -h, --help              display this help\n -V, --version           display version\n\nFor more details see lscpu(1).\n"
    )
    .into_bytes()
}

#[derive(Clone, Default)]
struct CpuInfoFields {
    vendor_id: String,
    cpu_family: String,
    model: String,
    model_name: String,
    stepping: String,
    microcode: String,
    bogomips: String,
    flags: String,
    address_sizes: String,
    cpu_mhz: String,
    cpu_count: usize,
}

#[derive(Clone)]
struct CacheEntry {
    name: String,
    kind: String,
    level: u32,
    one_size: u64,
    all_size: u64,
    instances: usize,
    ways: String,
    sets: String,
    coherency_line_size: String,
}

#[derive(Clone)]
struct CpuRow {
    cpu_id: usize,
    online: bool,
    node: usize,
    socket: usize,
    core: usize,
}

fn read_sys_str(sys: &dyn Sys, sysroot: &[u8], rel: &str) -> Option<String> {
    let mut path = Vec::new();
    if !sysroot.is_empty() && sysroot != b"/" {
        path.extend_from_slice(sysroot);
    }
    path.extend_from_slice(rel.as_bytes());
    let data = sys.read_file(&path).ok()?;
    Some(String::from(String::from_utf8_lossy(&data).trim()))
}

fn join_sys_path(sysroot: &[u8], rel: &str) -> Vec<u8> {
    let mut path = Vec::new();
    if !sysroot.is_empty() && sysroot != b"/" {
        path.extend_from_slice(sysroot);
    }
    path.extend_from_slice(rel.as_bytes());
    path
}

fn parse_size_suffix(s: &str) -> u64 {
    let t = s.trim();
    if let Some(n) = t.strip_suffix('K') {
        return n.trim().parse::<u64>().unwrap_or(0) * 1024;
    }
    if let Some(n) = t.strip_suffix('M') {
        return n.trim().parse::<u64>().unwrap_or(0) * 1024 * 1024;
    }
    if let Some(n) = t.strip_suffix('G') {
        return n.trim().parse::<u64>().unwrap_or(0) * 1024 * 1024 * 1024;
    }
    t.parse::<u64>().unwrap_or(0)
}

fn parse_cpuinfo(sys: &dyn Sys, sysroot: &[u8]) -> CpuInfoFields {
    let mut info = CpuInfoFields::default();
    let data = sys
        .read_file(&join_sys_path(sysroot, "/proc/cpuinfo"))
        .unwrap_or_default();
    for line in data.split(|&b| b == b'\n') {
        let s = String::from_utf8_lossy(line);
        let Some((k, v)) = s.split_once(':') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        match key {
            "processor" => info.cpu_count += 1,
            "vendor_id" if info.vendor_id.is_empty() => info.vendor_id = val.into(),
            "cpu family" if info.cpu_family.is_empty() => info.cpu_family = val.into(),
            "model" if info.model.is_empty() => info.model = val.into(),
            "model name" if info.model_name.is_empty() => info.model_name = val.into(),
            "stepping" if info.stepping.is_empty() => info.stepping = val.into(),
            "microcode" if info.microcode.is_empty() => info.microcode = val.into(),
            "bogomips" if info.bogomips.is_empty() => info.bogomips = val.into(),
            "flags" if info.flags.is_empty() => info.flags = val.into(),
            "address sizes" if info.address_sizes.is_empty() => info.address_sizes = val.into(),
            "cpu MHz" if info.cpu_mhz.is_empty() => info.cpu_mhz = val.into(),
            _ => {}
        }
    }
    info
}

fn mask_to_ids(words: &[u64], nbits: usize) -> Vec<usize> {
    let mut out = Vec::new();
    for idx in 0..nbits {
        let w = words.get(idx / 64).copied().unwrap_or(0);
        if ((w >> (idx % 64)) & 1) != 0 {
            out.push(idx);
        }
    }
    out
}

fn ids_to_words(ids: &[usize], nbits: usize) -> Vec<u64> {
    let mut words = alloc::vec![0u64; nbits.div_ceil(64).max(1)];
    for &id in ids {
        if id < nbits {
            words[id / 64] |= 1u64 << (id % 64);
        }
    }
    words
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

fn format_vuln_label(fname: &[u8]) -> String {
    let mut out = String::from("Vulnerability ");
    let mut first = true;
    for &b in fname {
        let ch = if b == b'_' {
            ' '
        } else if first {
            (b as char).to_ascii_uppercase()
        } else {
            b as char
        };
        out.push(ch);
        first = false;
    }
    out.push(':');
    out
}

fn format_vuln_text(raw: &str) -> String {
    if let Some(rest) = raw.strip_prefix("Mitigation") {
        let mut out = String::from("Mitigation");
        if !rest.is_empty() {
            let mut chars = rest.chars();
            let _ = chars.next();
            out.push(';');
            for ch in chars {
                if ch != ':' {
                    out.push(ch);
                }
            }
        }
        out
    } else {
        String::from(raw)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum OutputMode {
    Summary,
    Parse,
    Extended,
    Caches,
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let prog = short_program_name(program_name);
    let parsed = match parse_getopt_long(
        prog,
        args,
        &SPECS[..20],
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

    let mut mode = OutputMode::Summary;
    let mut json = false;
    let mut raw = false;
    let mut bytes = false;
    let mut hex_mask = false;
    let mut physical = false;
    let mut show_online = None;
    let mut col_arg: Option<Vec<u8>> = None;
    let mut sysroot: Vec<u8> = Vec::new();
    let mut list_columns = false;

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
                97 => show_online = Some((true, true)),
                98 => show_online = Some((true, false)),
                99 => show_online = Some((false, true)),
                66 => bytes = true,
                67 => {
                    mode = OutputMode::Caches;
                    col_arg = arg.map(|a| a.to_vec());
                }
                74 => json = true,
                101 => {
                    mode = OutputMode::Extended;
                    col_arg = arg.map(|a| a.to_vec());
                }
                112 => {
                    mode = OutputMode::Parse;
                    col_arg = arg.map(|a| a.to_vec());
                }
                114 => raw = true,
                115 => sysroot = arg.unwrap_or(b"").to_vec(),
                120 => hex_mask = true,
                121 => physical = true,
                72 => list_columns = true,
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

    if list_columns {
        let cols = b"CPU       NODE     SOCKET       CORE        L1d        L1i         L2         L3     ONLINE\n";
        return emit_out(sys, prog, cols);
    }

    let arch = sys
        .uname()
        .map(|u| String::from_utf8_lossy(&u.machine).into_owned())
        .unwrap_or_else(|_| String::from("x86_64"));
    let cpuinfo = parse_cpuinfo(sys, &sysroot);
    let max_bits = 1024usize;

    let present_ids = if let Some(s) = read_sys_str(sys, &sysroot, "/sys/devices/system/cpu/present") {
        let (w, rc) = cpulist_parse(s.as_bytes(), max_bits, true);
        if rc == 0 {
            mask_to_ids(&w, max_bits)
        } else {
            (0..cpuinfo.cpu_count.max(1)).collect()
        }
    } else {
        (0..cpuinfo.cpu_count.max(1)).collect()
    };

    let online_ids = if let Some(s) = read_sys_str(sys, &sysroot, "/sys/devices/system/cpu/online") {
        let (w, rc) = cpulist_parse(s.as_bytes(), max_bits, true);
        if rc == 0 {
            mask_to_ids(&w, max_bits)
        } else {
            present_ids.clone()
        }
    } else {
        present_ids.clone()
    };
    let online_set: BTreeSet<usize> = online_ids.iter().copied().collect();
    let offline_ids: Vec<usize> = present_ids
        .iter()
        .copied()
        .filter(|id| !online_set.contains(id))
        .collect();

    // NUMA nodes
    let mut numa_nodes: Vec<(usize, String)> = Vec::new();
    let mut cpu_to_node: BTreeMap<usize, usize> = BTreeMap::new();
    if let Some(node_online) = read_sys_str(sys, &sysroot, "/sys/devices/system/node/online") {
        let (w, rc) = cpulist_parse(node_online.as_bytes(), max_bits, true);
        if rc == 0 {
            for nid in mask_to_ids(&w, max_bits) {
                let rel = format!("/sys/devices/system/node/node{nid}/cpulist");
                if let Some(clist) = read_sys_str(sys, &sysroot, &rel) {
                    let (nw, nrc) = cpulist_parse(clist.as_bytes(), max_bits, true);
                    if nrc == 0 {
                        for cid in mask_to_ids(&nw, max_bits) {
                            cpu_to_node.insert(cid, nid);
                        }
                    }
                    numa_nodes.push((nid, clist));
                }
            }
        }
    }
    if numa_nodes.is_empty() && !online_ids.is_empty() {
        let w = ids_to_words(&online_ids, max_bits);
        let list_s = String::from_utf8_lossy(&cpulist_create(&w, max_bits)).into_owned();
        for &cid in &online_ids {
            cpu_to_node.insert(cid, 0);
        }
        numa_nodes.push((0, list_s));
    }

    // Topology + Caches
    let mut raw_pkg_ids: Vec<usize> = Vec::new();
    let mut raw_core_pairs: Vec<(usize, usize)> = Vec::new();
    let mut cpu_rows: Vec<CpuRow> = Vec::new();
    let mut pkg_map: BTreeMap<usize, usize> = BTreeMap::new();
    let mut core_map: BTreeMap<(usize, usize), usize> = BTreeMap::new();

    // Key: (level, kind_rank, name) -> (one_size, type, ways, sets, coh, unique_shared_maps)
    struct CacheAcc {
        level: u32,
        name: String,
        kind: String,
        one_size: u64,
        ways: String,
        sets: String,
        coherency: String,
        shared_maps: BTreeSet<String>,
    }
    let mut cache_map: BTreeMap<(u32, u8, String), CacheAcc> = BTreeMap::new();

    for &cid in &present_ids {
        let is_on = online_set.contains(&cid);
        let phys_pkg = read_sys_str(
            sys,
            &sysroot,
            &format!("/sys/devices/system/cpu/cpu{cid}/topology/physical_package_id"),
        )
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(0);
        let phys_core = read_sys_str(
            sys,
            &sysroot,
            &format!("/sys/devices/system/cpu/cpu{cid}/topology/core_id"),
        )
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(cid);
        if !pkg_map.contains_key(&phys_pkg) {
            let next_id = pkg_map.len();
            pkg_map.insert(phys_pkg, next_id);
        }
        let log_sock = if physical { phys_pkg } else { pkg_map[&phys_pkg] };
        let core_key = (phys_pkg, phys_core);
        if !core_map.contains_key(&core_key) {
            let next_core = core_map.len();
            core_map.insert(core_key, next_core);
        }
        let log_core = if physical { phys_core } else { core_map[&core_key] };
        raw_pkg_ids.push(log_sock);
        raw_core_pairs.push((log_sock, log_core));

        cpu_rows.push(CpuRow {
            cpu_id: cid,
            online: is_on,
            node: *cpu_to_node.get(&cid).unwrap_or(&0),
            socket: log_sock,
            core: log_core,
        });

        for idx in 0..8usize {
            let base = format!("/sys/devices/system/cpu/cpu{cid}/cache/index{idx}");
            let Some(level_s) = read_sys_str(sys, &sysroot, &format!("{base}/level")) else {
                break;
            };
            let level = level_s.parse::<u32>().unwrap_or(1);
            let kind = read_sys_str(sys, &sysroot, &format!("{base}/type"))
                .unwrap_or_else(|| String::from("Unified"));
            let (suffix, rank) = match kind.as_str() {
                "Data" => ("d", 0u8),
                "Instruction" => ("i", 1u8),
                _ => ("", 2u8),
            };
            let cname = format!("L{level}{suffix}");
            let size_s = read_sys_str(sys, &sysroot, &format!("{base}/size")).unwrap_or_default();
            let one_size = parse_size_suffix(&size_s);
            let cache_id = read_sys_str(sys, &sysroot, &format!("{base}/id"))
                .unwrap_or_else(|| {
                    read_sys_str(sys, &sysroot, &format!("{base}/shared_cpu_list"))
                        .unwrap_or_else(|| format!("{cid}"))
                });
            let ways = read_sys_str(sys, &sysroot, &format!("{base}/ways_of_associativity"))
                .unwrap_or_default();
            let sets = read_sys_str(sys, &sysroot, &format!("{base}/number_of_sets"))
                .unwrap_or_default();
            let coherency = read_sys_str(sys, &sysroot, &format!("{base}/coherency_line_size"))
                .unwrap_or_default();
            let acc = cache_map
                .entry((level, rank, cname.clone()))
                .or_insert_with(|| CacheAcc {
                    level,
                    name: cname,
                    kind,
                    one_size,
                    ways,
                    sets,
                    coherency,
                    shared_maps: BTreeSet::new(),
                });
            acc.shared_maps.insert(cache_id);
        }
    }

    let caches: Vec<CacheEntry> = cache_map
        .into_values()
        .map(|acc| {
            let instances = acc.shared_maps.len().max(1);
            CacheEntry {
                name: acc.name,
                kind: acc.kind,
                level: acc.level,
                one_size: acc.one_size,
                all_size: acc.one_size.saturating_mul(instances as u64),
                instances,
                ways: acc.ways,
                sets: acc.sets,
                coherency_line_size: acc.coherency,
            }
        })
        .collect();

    match mode {
        OutputMode::Caches => {
            let cols: Vec<String> = if let Some(ref raw_c) = col_arg {
                String::from_utf8_lossy(raw_c)
                    .split(',')
                    .map(|s| s.trim().to_ascii_uppercase())
                    .filter(|s| !s.is_empty())
                    .collect()
            } else {
                alloc::vec![
                    "NAME".into(),
                    "ONE-SIZE".into(),
                    "ALL-SIZE".into(),
                    "WAYS".into(),
                    "TYPE".into(),
                    "LEVEL".into(),
                    "SETS".into(),
                    "PHY-LINE".into(),
                    "COHERENCY-SIZE".into(),
                ]
            };
            let table: Vec<Vec<String>> = caches
                .iter()
                .map(|c| {
                    cols.iter()
                        .map(|col| match col.as_str() {
                            "NAME" => c.name.clone(),
                            "ONE-SIZE" => {
                                if bytes {
                                    format!("{}", c.one_size)
                                } else {
                                    String::from_utf8_lossy(&ul_size_to_human(c.one_size, false, false, false)).into_owned()
                                }
                            }
                            "ALL-SIZE" => {
                                if bytes {
                                    format!("{}", c.all_size)
                                } else {
                                    String::from_utf8_lossy(&ul_size_to_human(c.all_size, false, false, false)).into_owned()
                                }
                            }
                            "WAYS" => c.ways.clone(),
                            "TYPE" => c.kind.clone(),
                            "LEVEL" => format!("{}", c.level),
                            "SETS" => c.sets.clone(),
                            "PHY-LINE" => String::from("1"),
                            "COHERENCY-SIZE" => c.coherency_line_size.clone(),
                            _ => String::new(),
                        })
                        .collect()
                })
                .collect();
            let mut out = String::new();
            if raw {
                out.push_str(&cols.join(" "));
                out.push('\n');
                for row in &table {
                    out.push_str(&row.join(" "));
                    out.push('\n');
                }
                return emit_out(sys, prog, out.as_bytes());
            }
            let widths: Vec<usize> = (0..cols.len())
                .map(|ci| {
                    let wmax = table.iter().map(|r| r[ci].len()).max().unwrap_or(0);
                    scols_column_width(wmax, cols[ci].len(), 0, false)
                })
                .collect();
            for (ci, h) in cols.iter().enumerate() {
                if ci > 0 {
                    out.push(' ');
                }
                let right = !matches!(h.as_str(), "NAME" | "TYPE");
                if ci + 1 == cols.len() && !right {
                    out.push_str(h);
                } else if right {
                    out.push_str(&format!("{h:>w$}", w = widths[ci]));
                } else {
                    out.push_str(&format!("{h:<w$}", w = widths[ci]));
                }
            }
            out.push('\n');
            for row in &table {
                for (ci, cell) in row.iter().enumerate() {
                    if ci > 0 {
                        out.push(' ');
                    }
                    let right = !matches!(cols[ci].as_str(), "NAME" | "TYPE");
                    if ci + 1 == cols.len() && !right {
                        out.push_str(cell);
                    } else if right {
                        out.push_str(&format!("{cell:>w$}", w = widths[ci]));
                    } else {
                        out.push_str(&format!("{cell:<w$}", w = widths[ci]));
                    }
                }
                out.push('\n');
            }
            emit_out(sys, prog, out.as_bytes())
        }
        OutputMode::Parse => {
            let (inc_on, inc_off) = show_online.unwrap_or((true, false));
            let cols: Vec<String> = if let Some(ref raw_c) = col_arg {
                String::from_utf8_lossy(raw_c)
                    .split(',')
                    .map(|s| s.trim().to_ascii_uppercase())
                    .filter(|s| !s.is_empty())
                    .collect()
            } else {
                alloc::vec!["CPU".into(), "CORE".into(), "SOCKET".into(), "NODE".into()]
            };
            let hdrs: Vec<&str> = cols
                .iter()
                .map(|c| match c.as_str() {
                    "CPU" => "CPU",
                    "NODE" => "Node",
                    "SOCKET" => "Socket",
                    "CORE" => "Core",
                    "ONLINE" => "Online",
                    "MHZ" => "MHz",
                    other => other,
                })
                .collect();
            let mut out = String::from(
                "# The following is the parsable format, which can be fed to other\n# programs. Each different item in every column has an unique ID\n# starting usually from zero.\n# ",
            );
            out.push_str(&hdrs.join(","));
            out.push('\n');
            for r in &cpu_rows {
                if (r.online && !inc_on) || (!r.online && !inc_off) {
                    continue;
                }
                let vals: Vec<String> = cols
                    .iter()
                    .map(|c| match c.as_str() {
                        "CPU" => format!("{}", r.cpu_id),
                        "NODE" => format!("{}", r.node),
                        "SOCKET" => format!("{}", r.socket),
                        "CORE" => format!("{}", r.core),
                        "ONLINE" => String::from(if r.online { "yes" } else { "no" }),
                        "MHZ" => cpuinfo.cpu_mhz.clone(),
                        _ => String::new(),
                    })
                    .collect();
                out.push_str(&vals.join(","));
                out.push('\n');
            }
            emit_out(sys, prog, out.as_bytes())
        }
        OutputMode::Extended => {
            let (inc_on, inc_off) = show_online.unwrap_or((true, true));
            let cols: Vec<String> = if let Some(ref raw_c) = col_arg {
                String::from_utf8_lossy(raw_c)
                    .split(',')
                    .map(|s| s.trim().to_ascii_uppercase())
                    .filter(|s| !s.is_empty())
                    .collect()
            } else {
                alloc::vec![
                    "CPU".into(),
                    "NODE".into(),
                    "SOCKET".into(),
                    "CORE".into(),
                    "ONLINE".into(),
                ]
            };
            let rows: Vec<Vec<String>> = cpu_rows
                .iter()
                .filter(|r| (r.online && inc_on) || (!r.online && inc_off))
                .map(|r| {
                    cols.iter()
                        .map(|c| match c.as_str() {
                            "CPU" => format!("{}", r.cpu_id),
                            "NODE" => format!("{}", r.node),
                            "SOCKET" => format!("{}", r.socket),
                            "CORE" => format!("{}", r.core),
                            "ONLINE" => String::from(if r.online { "yes" } else { "no" }),
                            "MHZ" => cpuinfo.cpu_mhz.clone(),
                            _ => String::new(),
                        })
                        .collect()
                })
                .collect();
            let mut out = String::new();
            let widths: Vec<usize> = (0..cols.len())
                .map(|ci| {
                    let wmax = rows.iter().map(|r| r[ci].len()).max().unwrap_or(0);
                    scols_column_width(wmax, cols[ci].len(), 0, false)
                })
                .collect();
            for (ci, h) in cols.iter().enumerate() {
                if ci > 0 {
                    out.push(' ');
                }
                let right = !matches!(h.as_str(), "ONLINE");
                if right {
                    out.push_str(&format!("{h:>w$}", w = widths[ci]));
                } else {
                    out.push_str(&format!("{h:<w$}", w = widths[ci]));
                }
            }
            out.push('\n');
            for row in &rows {
                for (ci, cell) in row.iter().enumerate() {
                    if ci > 0 {
                        out.push(' ');
                    }
                    let right = !matches!(cols[ci].as_str(), "ONLINE");
                    if right {
                        out.push_str(&format!("{cell:>w$}", w = widths[ci]));
                    } else {
                        out.push_str(&format!("{cell:<w$}", w = widths[ci]));
                    }
                }
                out.push('\n');
            }
            emit_out(sys, prog, out.as_bytes())
        }
        OutputMode::Summary => {
            let mut rows: Vec<(String, String)> = Vec::new();
            rows.push(("Architecture:".into(), arch.clone()));
            if arch == "x86_64" || cpuinfo.flags.split_whitespace().any(|f| f == "lm") {
                rows.push(("CPU op-mode(s):".into(), "32-bit, 64-bit".into()));
            }
            if !cpuinfo.address_sizes.is_empty() {
                rows.push(("Address sizes:".into(), cpuinfo.address_sizes.clone()));
            }
            let byte_order = if cfg!(target_endian = "little") {
                "Little Endian"
            } else {
                "Big Endian"
            };
            rows.push(("Byte Order:".into(), byte_order.into()));
            rows.push(("CPU(s):".into(), format!("{}", present_ids.len())));
            let on_words = ids_to_words(&online_ids, max_bits);
            let on_str = if hex_mask {
                format!("0x{}", String::from_utf8_lossy(&cpumask_create(&on_words, max_bits)))
            } else {
                String::from_utf8_lossy(&cpulist_create(&on_words, max_bits)).into_owned()
            };
            rows.push((
                if hex_mask {
                    "On-line CPU(s) mask:".into()
                } else {
                    "On-line CPU(s) list:".into()
                },
                on_str,
            ));
            if !offline_ids.is_empty() {
                let off_words = ids_to_words(&offline_ids, max_bits);
                let off_str = if hex_mask {
                    format!("0x{}", String::from_utf8_lossy(&cpumask_create(&off_words, max_bits)))
                } else {
                    String::from_utf8_lossy(&cpulist_create(&off_words, max_bits)).into_owned()
                };
                rows.push((
                    if hex_mask {
                        "Off-line CPU(s) mask:".into()
                    } else {
                        "Off-line CPU(s) list:".into()
                    },
                    off_str,
                ));
            }
            if !cpuinfo.vendor_id.is_empty() {
                rows.push(("Vendor ID:".into(), cpuinfo.vendor_id.clone()));
            }
            if !cpuinfo.model_name.is_empty() {
                rows.push(("Model name:".into(), cpuinfo.model_name.clone()));
            }
            if !cpuinfo.cpu_family.is_empty() {
                rows.push(("CPU family:".into(), cpuinfo.cpu_family.clone()));
            }
            if !cpuinfo.model.is_empty() {
                rows.push(("Model:".into(), cpuinfo.model.clone()));
            }
            let n_sockets = pkg_map.len().max(1);
            let n_cores = core_map.len().max(1);
            let threads_per_core = (present_ids.len() / n_cores).max(1);
            let cores_per_socket = (n_cores / n_sockets).max(1);
            rows.push(("Thread(s) per core:".into(), format!("{threads_per_core}")));
            rows.push(("Core(s) per socket:".into(), format!("{cores_per_socket}")));
            rows.push(("Socket(s):".into(), format!("{n_sockets}")));
            if !cpuinfo.stepping.is_empty() {
                rows.push(("Stepping:".into(), cpuinfo.stepping.clone()));
            }
            if !cpuinfo.microcode.is_empty() {
                rows.push(("Microcode version:".into(), cpuinfo.microcode.clone()));
            }
            if !cpuinfo.bogomips.is_empty() {
                let bm = cpuinfo
                    .bogomips
                    .parse::<f64>()
                    .map(|v| format!("{v:.2}"))
                    .unwrap_or_else(|_| cpuinfo.bogomips.clone());
                rows.push(("BogoMIPS:".into(), bm));
            }
            if !cpuinfo.flags.is_empty() {
                rows.push(("Flags:".into(), cpuinfo.flags.clone()));
            }
            let virt = if cpuinfo.flags.split_whitespace().any(|f| f == "svm") {
                Some("AMD-V")
            } else if cpuinfo.flags.split_whitespace().any(|f| f == "vmx") {
                Some("VT-x")
            } else {
                None
            };
            if let Some(v) = virt {
                rows.push(("Virtualization:".into(), v.into()));
            }
            for c in &caches {
                let size_s = if bytes {
                    format!("{}", c.all_size)
                } else {
                    String::from_utf8_lossy(&ul_size_to_human(c.all_size, true, true, false)).into_owned()
                };
                let inst_word = if c.instances == 1 { "instance" } else { "instances" };
                rows.push((
                    format!("{} cache:", c.name),
                    format!("{size_s} ({} {inst_word})", c.instances),
                ));
            }
            if !numa_nodes.is_empty() {
                rows.push(("NUMA node(s):".into(), format!("{}", numa_nodes.len())));
                for (nid, clist) in &numa_nodes {
                    rows.push((format!("NUMA node{nid} CPU(s):"), clist.clone()));
                }
            }
            if let Ok(mut entries) = sys.read_dir(&join_sys_path(sysroot.as_slice(), "/sys/devices/system/cpu/vulnerabilities")) {
                entries.sort_by(|a, b| a.0.cmp(&b.0));
                for (fname, _) in entries {
                    if fname == b"." || fname == b".." {
                        continue;
                    }
                    let rel = format!(
                        "/sys/devices/system/cpu/vulnerabilities/{}",
                        String::from_utf8_lossy(&fname)
                    );
                    if let Some(val) = read_sys_str(sys, &sysroot, &rel) {
                        rows.push((format_vuln_label(&fname), format_vuln_text(&val)));
                    }
                }
            }

            if json {
                let mut out = String::from("{\n   \"lscpu\": [\n");
                for (idx, (field, data)) in rows.iter().enumerate() {
                    if idx == 0 {
                        out.push_str("      {\n");
                    } else {
                        out.push_str(",{\n");
                    }
                    out.push_str(&format!(
                        "         \"field\": \"{}\",\n         \"data\": \"{}\"\n      }}",
                        json_escape(field),
                        json_escape(data)
                    ));
                }
                out.push_str("\n   ]\n}\n");
                return emit_out(sys, prog, out.as_bytes());
            }

            let col0_w = rows.iter().map(|(f, _)| f.len()).max().unwrap_or(0);
            let mut out = String::new();
            for (field, data) in &rows {
                out.push_str(&format!("{field:<w$} {data}\n", w = col0_w));
            }
            emit_out(sys, prog, out.as_bytes())
        }
    }
}
