// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    bitset_get, cpulist_create, cpulist_parse, cpumask_create, cpumask_parse, format_ul_version,
    scols_column_width, ul_size_to_human,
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

const ARM_PARTS: &[(i32, &str)] = &[
    (0x810, "ARM810"), (0x920, "ARM920"), (0x922, "ARM922"), (0x926, "ARM926"),
    (0x940, "ARM940"), (0x946, "ARM946"), (0x966, "ARM966"), (0xa20, "ARM1020"),
    (0xa22, "ARM1022"), (0xa26, "ARM1026"), (0xb02, "ARM11-MPCore"), (0xb36, "ARM1136"),
    (0xb56, "ARM1156"), (0xb76, "ARM1176"), (0xc05, "Cortex-A5"), (0xc07, "Cortex-A7"),
    (0xc08, "Cortex-A8"), (0xc09, "Cortex-A9"), (0xc0d, "Cortex-A17"), (0xc0f, "Cortex-A15"),
    (0xc0e, "Cortex-A17"), (0xc14, "Cortex-R4"), (0xc15, "Cortex-R5"), (0xc17, "Cortex-R7"),
    (0xc18, "Cortex-R8"), (0xc20, "Cortex-M0"), (0xc21, "Cortex-M1"), (0xc23, "Cortex-M3"),
    (0xc24, "Cortex-M4"), (0xc27, "Cortex-M7"), (0xc60, "Cortex-M0+"), (0xd01, "Cortex-A32"),
    (0xd02, "Cortex-A34"), (0xd03, "Cortex-A53"), (0xd04, "Cortex-A35"), (0xd05, "Cortex-A55"),
    (0xd06, "Cortex-A65"), (0xd07, "Cortex-A57"), (0xd08, "Cortex-A72"), (0xd09, "Cortex-A73"),
    (0xd0a, "Cortex-A75"), (0xd0b, "Cortex-A76"), (0xd0c, "Neoverse-N1"), (0xd0d, "Cortex-A77"),
    (0xd0e, "Cortex-A76AE"), (0xd13, "Cortex-R52"), (0xd14, "Cortex-R82AE"), (0xd15, "Cortex-R82"),
    (0xd16, "Cortex-R52+"), (0xd20, "Cortex-M23"), (0xd21, "Cortex-M33"), (0xd24, "Cortex-M52"),
    (0xd22, "Cortex-M55"), (0xd23, "Cortex-M85"), (0xd40, "Neoverse-V1"), (0xd41, "Cortex-A78"),
    (0xd42, "Cortex-A78AE"), (0xd43, "Cortex-A65AE"), (0xd44, "Cortex-X1"), (0xd46, "Cortex-A510"),
    (0xd47, "Cortex-A710"), (0xd48, "Cortex-X2"), (0xd49, "Neoverse-N2"), (0xd4a, "Neoverse-E1"),
    (0xd4b, "Cortex-A78C"), (0xd4c, "Cortex-X1C"), (0xd4d, "Cortex-A715"), (0xd4e, "Cortex-X3"),
    (0xd4f, "Neoverse-V2"), (0xd80, "Cortex-A520"), (0xd81, "Cortex-A720"), (0xd82, "Cortex-X4"),
    (0xd83, "Neoverse-V3AE"), (0xd84, "Neoverse-V3"), (0xd85, "Cortex-X925"), (0xd87, "Cortex-A725"),
    (0xd88, "Cortex-A520AE"), (0xd89, "Cortex-A720AE"), (0xd8e, "Neoverse-N3"), (0xd8f, "Cortex-A320"),
];
const BRCM_PARTS: &[(i32, &str)] = &[(0x0f, "Brahma-B15"), (0x100, "Brahma-B53"), (0x516, "ThunderX2")];
const DEC_PARTS: &[(i32, &str)] = &[(0xa10, "SA110"), (0xa11, "SA1100")];
const CAVIUM_PARTS: &[(i32, &str)] = &[
    (0x0a0, "ThunderX"), (0x0a1, "ThunderX-88XX"), (0x0a2, "ThunderX-81XX"),
    (0x0a3, "ThunderX-83XX"), (0x0af, "ThunderX2-99xx"), (0x0b0, "OcteonTX2"),
    (0x0b1, "OcteonTX2-98XX"), (0x0b2, "OcteonTX2-96XX"), (0x0b3, "OcteonTX2-95XX"),
    (0x0b8, "ThunderX3-T110"),
];
const APM_PARTS: &[(i32, &str)] = &[(0x000, "X-Gene")];
const QCOM_PARTS: &[(i32, &str)] = &[
    (0x001, "Oryon"), (0x00f, "Scorpion"), (0x02d, "Scorpion"), (0x04d, "Krait"),
    (0x06f, "Krait"), (0x201, "Kryo"), (0x205, "Kryo"), (0x211, "Kryo"),
    (0x800, "Falkor-V1/Kryo"), (0x801, "Kryo-V2"), (0x802, "Kryo-3XX-Gold"),
    (0x803, "Kryo-3XX-Silver"), (0x804, "Kryo-4XX-Gold"), (0x805, "Kryo-4XX-Silver"),
    (0xc00, "Falkor"), (0xc01, "Saphira"),
];
const SAMSUNG_PARTS: &[(i32, &str)] = &[(0x001, "exynos-m1"), (0x002, "exynos-m3"), (0x003, "exynos-m4"), (0x004, "exynos-m5")];
const NVIDIA_PARTS: &[(i32, &str)] = &[(0x000, "Denver"), (0x003, "Denver-2"), (0x004, "Carmel"), (0x010, "Olympus")];
const MARVELL_PARTS: &[(i32, &str)] = &[(0x131, "Feroceon-88FR131"), (0x581, "PJ4/PJ4b"), (0x584, "PJ4B-MP")];
const HISI_PARTS: &[(i32, &str)] = &[(0xd01, "TaiShan-v110"), (0xd02, "TaiShan-v120"), (0xd40, "Cortex-A76"), (0xd41, "Cortex-A77")];
const AMPERE_PARTS: &[(i32, &str)] = &[(0xac3, "Ampere-1"), (0xac4, "Ampere-1a")];

const HW_IMPLEMENTER: &[(i32, &str, &[(i32, &str)])] = &[
    (0x41, "ARM", ARM_PARTS),
    (0x42, "Broadcom", BRCM_PARTS),
    (0x43, "Cavium", CAVIUM_PARTS),
    (0x44, "DEC", DEC_PARTS),
    (0x46, "FUJITSU", &[]),
    (0x48, "HiSilicon", HISI_PARTS),
    (0x49, "Infineon", &[]),
    (0x4d, "Motorola/Freescale", &[]),
    (0x4e, "NVIDIA", NVIDIA_PARTS),
    (0x50, "APM", APM_PARTS),
    (0x51, "Qualcomm", QCOM_PARTS),
    (0x53, "Samsung", SAMSUNG_PARTS),
    (0x56, "Marvell", MARVELL_PARTS),
    (0x61, "Apple", &[]),
    (0x66, "Faraday", &[]),
    (0x69, "Intel", &[]),
    (0x6d, "Microsoft", &[]),
    (0x70, "Phytium", &[]),
    (0xc0, "Ampere", AMPERE_PARTS),
];

#[derive(Clone, Default)]
struct CpuType {
    vendor: String,
    machinetype: String,
    family: String,
    model: String,
    modelname: String,
    stepping: String,
    revision: String,
    microcode: String,
    bogomips: String,
    flags: String,
    addrsz: String,
    isa: String,
    mtid: String,
    dynamic_mhz: String,
    static_mhz: String,
    nthreads_per_core: usize,
    ncores: usize,
    nsockets: usize,
    nbooks: usize,
    ndrawers: usize,
    ncores_per_socket: usize,
    nsockets_per_book: usize,
    nbooks_per_drawer: usize,
    ndrawers_per_system: usize,
    coremaps: Vec<Vec<u64>>,
    socketmaps: Vec<Vec<u64>>,
    bookmaps: Vec<Vec<u64>>,
    drawermaps: Vec<Vec<u64>>,
    has_freq: bool,
    has_addresses: bool,
    has_configured: bool,
    has_polarization: bool,
    freqboost: i32,
    dispatching: i32,
}

impl CpuType {
    fn new() -> Self {
        Self {
            freqboost: -1,
            dispatching: -1,
            ..Self::default()
        }
    }
}

#[derive(Clone)]
struct CpuInfo {
    logical_id: usize,
    type_idx: Option<usize>,
    coreid: i32,
    socketid: i32,
    bookid: i32,
    drawerid: i32,
    address: i32,
    configured: i32,
    polarization: i32,
    mhz: String,
    bogomips: String,
    mhz_max: f64,
    mhz_min: f64,
    mhz_cur: f64,
}

impl CpuInfo {
    fn new(id: usize) -> Self {
        Self {
            logical_id: id,
            type_idx: None,
            coreid: -1,
            socketid: -1,
            bookid: -1,
            drawerid: -1,
            address: -1,
            configured: -1,
            polarization: -1,
            mhz: String::new(),
            bogomips: String::new(),
            mhz_max: 0.0,
            mhz_min: 0.0,
            mhz_cur: 0.0,
        }
    }
}

#[derive(Clone)]
struct CacheEntry {
    id: usize,
    name: String,
    kind: String,
    level: u32,
    size: u64,
    ways: u32,
    sets: u32,
    phy_line: u32,
    coherency_line_size: u32,
    sharedmap: Vec<u64>,
}

fn join_sys_path(sysroot: &[u8], rel: &str) -> Vec<u8> {
    let mut path = Vec::new();
    if !sysroot.is_empty() && sysroot != b"/" {
        path.extend_from_slice(sysroot);
    }
    path.extend_from_slice(rel.as_bytes());
    path
}

fn read_sys_str(sys: &dyn Sys, sysroot: &[u8], rel: &str) -> Option<String> {
    let data = sys.read_file(&join_sys_path(sysroot, rel)).ok()?;
    Some(String::from(String::from_utf8_lossy(&data).trim()))
}

fn path_exists(sys: &dyn Sys, sysroot: &[u8], rel: &str) -> bool {
    sys.lstat_kind(&join_sys_path(sysroot, rel)).is_ok()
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

fn mask_to_ids(words: &[u64], nbits: usize) -> Vec<usize> {
    let mut out = Vec::new();
    for idx in 0..nbits {
        if bitset_get(words, idx) {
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

fn cpuset_count(words: &[u64]) -> usize {
    words.iter().map(|w| w.count_ones() as usize).sum()
}

fn cpusets_intersect(a: &[u64], b: &[u64]) -> bool {
    a.iter().zip(b.iter()).any(|(&x, &y)| (x & y) != 0)
}

fn add_cpuset_to_array(arr: &mut Vec<Vec<u64>>, set: Vec<u64>) {
    if arr.iter().any(|existing| cpusets_intersect(existing, &set)) {
        return;
    }
    arr.push(set);
}

fn cpuset_ary_idx(cpu_id: usize, arr: &[Vec<u64>]) -> Option<usize> {
    arr.iter().position(|m| bitset_get(m, cpu_id))
}

fn key_cleanup(k: &str) -> (&str, Option<usize>) {
    let bytes = k.as_bytes();
    let mut i = bytes.len();
    while i > 0 && bytes[i - 1].is_ascii_digit() {
        i -= 1;
    }
    if i < bytes.len() {
        if let Ok(num) = k[i..].parse::<usize>() {
            return (k[..i].trim_end(), Some(num));
        }
    }
    (k, None)
}

fn parse_ecache(keynum: Option<usize>, val: &str) -> Option<CacheEntry> {
    let scope_pos = val.find("scope=")? + 6;
    if val[scope_pos..].starts_with("Private") {
        return None;
    }
    let lvl_pos = val.find("level=")? + 6;
    let level: u32 = val[lvl_pos..]
        .split_whitespace()
        .next()?
        .parse()
        .ok()?;
    let type_pos = val.find("type=")? + 5;
    let type_tok = val[type_pos..].split_whitespace().next()?;
    let (suffix, kind) = if type_tok.starts_with("Data") {
        ("d", "Data")
    } else if type_tok.starts_with("Instruction") {
        ("i", "Instruction")
    } else if type_tok.starts_with("Unified") {
        ("", "Unified")
    } else {
        return None;
    };
    let sz_pos = val.find("size=")? + 5;
    let sz_kb: u64 = val[sz_pos..]
        .split(|c: char| !c.is_ascii_digit())
        .next()?
        .parse()
        .ok()?;
    let ls_pos = val.find("line_size=")? + 10;
    let line_size: u32 = val[ls_pos..]
        .split(|c: char| !c.is_ascii_digit())
        .next()?
        .parse()
        .ok()?;
    let as_pos = val.find("associativity=")? + 14;
    let ways: u32 = val[as_pos..]
        .split(|c: char| !c.is_ascii_digit())
        .next()?
        .parse()
        .ok()?;
    let size = sz_kb * 1024;
    let sets = if line_size > 0 && ways > 0 {
        ((size / line_size as u64) / ways as u64) as u32
    } else {
        0
    };
    Some(CacheEntry {
        id: keynum.unwrap_or(0),
        name: format!("L{level}{suffix}"),
        kind: String::from(kind),
        level,
        size,
        ways,
        sets,
        phy_line: 1,
        coherency_line_size: line_size,
        sharedmap: Vec::new(),
    })
}

fn cputype_field_mut<'a>(ct: &'a mut CpuType, key: &str) -> Option<&'a mut String> {
    match key {
        "ASEs implemented" | "Features" | "features" | "flags" | "type" => Some(&mut ct.flags),
        "Address Sizes" | "address sizes" => Some(&mut ct.addrsz),
        "BogoMIPS" | "bogomips per cpu" => Some(&mut ct.bogomips),
        "CPU Family" | "cpu family" | "family" | "marchid" => Some(&mut ct.family),
        "CPU Revision" | "CPU revision" | "revision" => Some(&mut ct.revision),
        "CPU implementer" | "mvendorid" | "vendor" | "vendor_id" => Some(&mut ct.vendor),
        "CPU part" | "cpu model" | "mimpid" | "model" => Some(&mut ct.model),
        "CPU variant" | "stepping" => Some(&mut ct.stepping),
        "ISA" | "isa" => Some(&mut ct.isa),
        "Model Name" | "cpu" | "model name" | "uarch" => Some(&mut ct.modelname),
        "max thread id" => Some(&mut ct.mtid),
        "microcode" => Some(&mut ct.microcode),
        _ => None,
    }
}

fn parse_cpuinfo(
    sys: &dyn Sys,
    sysroot: &[u8],
    cpus: &mut [CpuInfo],
) -> (Vec<CpuType>, Vec<CacheEntry>) {
    let mut cputypes: Vec<CpuType> = Vec::new();
    let mut ecaches: Vec<CacheEntry> = Vec::new();
    let data = sys
        .read_file(&join_sys_path(sysroot, "/proc/cpuinfo"))
        .unwrap_or_default();

    let mut curr_cpu_idx: Option<usize> = None;
    let mut curr_type_idx: Option<usize> = None;

    for raw_line in data.split(|&b| b == b'\n') {
        let s = String::from_utf8_lossy(raw_line);
        let p = s.trim_start();
        if p.is_empty() {
            continue;
        }
        let Some((raw_k, raw_v)) = p.split_once(':') else {
            continue;
        };
        let (key, keynum) = key_cleanup(raw_k.trim());
        let val = raw_v.trim();
        if val.is_empty() {
            continue;
        }

        match key {
            "processor" | "cpu number" => {
                let id = keynum.unwrap_or_else(|| val.parse::<usize>().unwrap_or(usize::MAX));
                if let (Some(ci), Some(ti)) = (curr_cpu_idx, curr_type_idx) {
                    cpus[ci].type_idx = Some(ti);
                }
                curr_cpu_idx = cpus.iter().position(|c| c.logical_id == id);
            }
            "CPU MHz" | "cpu MHz" => {
                if let Some(ci) = curr_cpu_idx {
                    cpus[ci].mhz = String::from(val);
                    if let Ok(v) = val.parse::<f64>() {
                        cpus[ci].mhz_cur = v;
                    }
                }
            }
            "bogomips" => {
                if let Some(ci) = curr_cpu_idx {
                    cpus[ci].bogomips = String::from(val);
                    if let Some(ti) = curr_type_idx {
                        if cputypes[ti].bogomips.is_empty() {
                            cputypes[ti].bogomips = String::from(val);
                        }
                    }
                }
            }
            "cpu MHz dynamic" => {
                if let Some(ti) = curr_type_idx {
                    if cputypes[ti].dynamic_mhz.is_empty() {
                        cputypes[ti].dynamic_mhz = String::from(val);
                    }
                }
            }
            "cpu MHz static" => {
                if let Some(ti) = curr_type_idx {
                    if cputypes[ti].static_mhz.is_empty() {
                        cputypes[ti].static_mhz = String::from(val);
                    }
                }
            }
            "cache" => {
                if let Some(ec) = parse_ecache(keynum, val) {
                    ecaches.push(ec);
                }
            }
            _ => {
                let need_new = match curr_type_idx {
                    None => cputype_field_mut(&mut CpuType::new(), key).is_some(),
                    Some(ti) => cputype_field_mut(&mut cputypes[ti], key)
                        .is_some_and(|f| !f.is_empty()),
                };
                if need_new {
                    if cputype_field_mut(&mut CpuType::new(), key).is_some() {
                        cputypes.push(CpuType::new());
                        curr_type_idx = Some(cputypes.len() - 1);
                    }
                }
                if let Some(ti) = curr_type_idx {
                    if let Some(f) = cputype_field_mut(&mut cputypes[ti], key) {
                        *f = String::from(val);
                    }
                }
            }
        }
    }

    if let (Some(ci), Some(ti)) = (curr_cpu_idx, curr_type_idx) {
        if cpus[ci].type_idx.is_none() {
            cpus[ci].type_idx = Some(ti);
        }
    }

    // Deduplicate CPU types identically to lscpu-cputype.c
    if !cputypes.is_empty() {
        let mut order: Vec<usize> = (0..cputypes.len()).collect();
        order.sort_by(|&a, &b| {
            let ta = &cputypes[a];
            let tb = &cputypes[b];
            (&ta.vendor, &ta.model, &ta.modelname, &ta.stepping).cmp(&(
                &tb.vendor,
                &tb.model,
                &tb.modelname,
                &tb.stepping,
            ))
        });

        let mut new_types: Vec<CpuType> = Vec::new();
        let mut remap = alloc::vec![0usize; cputypes.len()];
        for &old_idx in &order {
            let t = &cputypes[old_idx];
            if let Some(pos) = new_types.iter().position(|u| {
                u.vendor == t.vendor
                    && u.model == t.model
                    && u.modelname == t.modelname
                    && u.stepping == t.stepping
            }) {
                remap[old_idx] = pos;
            } else {
                let pos = new_types.len();
                new_types.push(t.clone());
                remap[old_idx] = pos;
            }
        }
        cputypes = new_types;
        for c in cpus.iter_mut() {
            if let Some(ti) = c.type_idx {
                c.type_idx = Some(remap[ti]);
            }
        }

        // Collapse ppc trailing summary type if cputypes[0] is subset of cputypes[1]
        if cputypes.len() == 2 {
            let ct = &cputypes[0];
            let mt = &cputypes[1];
            let sub = (ct.model.is_empty() || ct.model == mt.model)
                && (ct.modelname.is_empty() || ct.modelname == mt.modelname)
                && (ct.vendor.is_empty() || ct.vendor == mt.vendor)
                && (ct.bogomips.is_empty() || ct.bogomips == mt.bogomips)
                && (ct.revision.is_empty() || ct.revision == mt.revision);
            if sub {
                cputypes.remove(0);
                for c in cpus.iter_mut() {
                    if c.type_idx == Some(1) {
                        c.type_idx = Some(0);
                    }
                }
            }
        }
    }

    if !cputypes.is_empty() {
        for c in cpus.iter_mut() {
            if c.type_idx.is_none() {
                c.type_idx = Some(0);
            }
        }
    }

    ecaches.sort_by(|a, b| a.name.cmp(&b.name));
    (cputypes, ecaches)
}

fn parse_hex_opt(s: &str) -> Option<i32> {
    let rest = s.strip_prefix("0x")?;
    i32::from_str_radix(rest, 16).ok()
}

fn decode_arm(cputypes: &mut [CpuType]) {
    for ct in cputypes.iter_mut() {
        let Some(impl_id) = parse_hex_opt(&ct.vendor) else {
            continue;
        };
        if let Some(&(_, impl_name, parts)) = HW_IMPLEMENTER.iter().find(|&&(id, _, _)| id == impl_id)
        {
            ct.vendor = String::from(impl_name);
            if let Some(part_id) = parse_hex_opt(&ct.model) {
                if let Some(&(_, pname)) = parts.iter().find(|&&(id, _)| id == part_id) {
                    ct.modelname = String::from(pname);
                }
            }
        }
        if impl_id == 0x41 && !ct.revision.is_empty() && !ct.stepping.is_empty() {
            if let Ok(rev) = ct.revision.parse::<i32>() {
                let var = if let Some(h) = ct.stepping.strip_prefix("0x") {
                    i32::from_str_radix(h, 16).ok()
                } else {
                    ct.stepping.parse::<i32>().ok()
                };
                if let Some(v) = var {
                    ct.stepping = format!("r{v}p{rev}");
                }
            }
        }
    }
}

fn is_arm_dump(is_live: bool, arch: &str, cputypes: &[CpuType]) -> bool {
    if is_live {
        return arch == "aarch64";
    }
    for ct in cputypes {
        if let Some(id) = parse_hex_opt(&ct.vendor) {
            if HW_IMPLEMENTER.iter().any(|&(hid, _, _)| hid == id) {
                return true;
            }
        }
    }
    false
}

fn is_riscv(ct: &CpuType) -> bool {
    let low = ct.isa.to_ascii_lowercase();
    low.starts_with("rv32") || low.starts_with("rv64") || low.starts_with("rv128")
}

fn format_riscv_isa(isa: &str) -> String {
    let mut parts: Vec<&str> = isa.split('_').filter(|s| !s.is_empty()).collect();
    if parts.len() > 1 {
        parts[1..].sort();
    }
    parts.join(" ")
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

fn is_devtree_compatible(sys: &dyn Sys, sysroot: &[u8], needle: &str) -> bool {
    let Ok(data) = sys.read_file(&join_sys_path(sysroot, "/proc/device-tree/compatible")) else {
        return false;
    };
    data.split(|&b| b == 0)
        .any(|s| core::str::from_utf8(s) == Ok(needle))
}

fn detect_virtualization(
    sys: &dyn Sys,
    sysroot: &[u8],
    default_ct: Option<&CpuType>,
) -> (Option<&'static str>, Option<String>, Option<&'static str>, Option<&'static str>) {
    let cpuflag = default_ct.and_then(|ct| {
        if ct.flags.split_whitespace().any(|f| f == "svm") {
            Some("AMD-V")
        } else if ct.flags.split_whitespace().any(|f| f == "vmx") {
            Some("VT-x")
        } else {
            None
        }
    });

    if let Some(osrel) = read_sys_str(sys, sysroot, "/proc/sys/kernel/osrelease") {
        if osrel.contains("Microsoft") {
            return (cpuflag, None, Some("Windows Subsystem for Linux"), Some("container"));
        }
    }

    // PowerPC
    if path_exists(sys, sysroot, "/proc/iSeries") {
        return (cpuflag, None, Some("OS/400"), Some("para"));
    } else if is_devtree_compatible(sys, sysroot, "ibm,powernv") {
        // Bare metal PowerNV
    } else if path_exists(sys, sysroot, "/proc/device-tree/ibm,partition-name")
        && path_exists(sys, sysroot, "/proc/device-tree/hmc-managed?")
        && !path_exists(sys, sysroot, "/proc/device-tree/chosen/qemu,graphic-width")
    {
        let pname = read_sys_str(sys, sysroot, "/proc/device-tree/ibm,partition-name").unwrap_or_default();
        let pname = pname.trim_end_matches('\0');
        let vtype = if pname == "full" { "none" } else { "para" };
        return (cpuflag, None, Some("pHyp"), Some(vtype));
    } else if is_devtree_compatible(sys, sysroot, "qemu,pseries") {
        return (cpuflag, None, Some("KVM"), Some("para"));
    }

    if path_exists(sys, sysroot, "/proc/xen") {
        let dom0 = read_sys_str(sys, sysroot, "/proc/xen/capabilities")
            .is_some_and(|c| c.split_whitespace().next() == Some("control_d"));
        return (
            cpuflag,
            None,
            Some("Xen"),
            Some(if dom0 { "none" } else { "para" }),
        );
    }

    if let Ok(pci) = sys.read_file(&join_sys_path(sysroot, "/proc/bus/pci/devices")) {
        let s = String::from_utf8_lossy(&pci);
        for line in s.lines() {
            let mut cols = line.split_whitespace();
            let _ = cols.next();
            if let Some(vendev) = cols.next() {
                if vendev.len() == 8 {
                    let ven = &vendev[..4];
                    let dev = &vendev[4..];
                    if ven == "5853" && dev == "0001" {
                        return (cpuflag, None, Some("Xen"), Some("full"));
                    }
                    if ven == "15ad" && dev == "0710" {
                        return (cpuflag, None, Some("VMware"), Some("full"));
                    }
                    if ven == "80ee" && dev == "beef" {
                        return (cpuflag, None, Some("Oracle"), Some("full"));
                    }
                }
            }
        }
    }

    if let Ok(sysinfo) = sys.read_file(&join_sys_path(sysroot, "/proc/sysinfo")) {
        let s = String::from_utf8_lossy(&sysinfo);
        let mut hv = Some(String::from("PR/SM"));
        let mut vendor = "IBM";
        for line in s.lines() {
            if line.contains("Control Program:") {
                if line.contains("KVM") {
                    vendor = "KVM";
                } else {
                    vendor = "IBM";
                }
                if let Some((_, rhs)) = line.split_once(':') {
                    let norm = rhs.split_whitespace().collect::<Vec<_>>().join(" ");
                    if !norm.is_empty() {
                        hv = Some(norm);
                    }
                }
                break;
            }
        }
        return (cpuflag, hv, Some(vendor), Some("full"));
    }

    if path_exists(sys, sysroot, "/proc/vz") && !path_exists(sys, sysroot, "/proc/bc") {
        return (cpuflag, None, Some("Parallels"), Some("container"));
    }

    (cpuflag, None, None, None)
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

    let is_live = sysroot.is_empty() || sysroot == b"/";
    let arch = sys
        .uname()
        .map(|u| String::from_utf8_lossy(&u.machine).into_owned())
        .unwrap_or_else(|_| String::from("x86_64"));

    let maxcpus = read_sys_str(sys, &sysroot, "/sys/devices/system/cpu/kernel_max")
        .and_then(|s| s.parse::<usize>().ok())
        .map(|v| v + 1)
        .unwrap_or(2048)
        .max(256);

    let possible_ids = if let Some(s) = read_sys_str(sys, &sysroot, "/sys/devices/system/cpu/possible") {
        let (w, rc) = cpulist_parse(s.as_bytes(), maxcpus, true);
        if rc == 0 {
            mask_to_ids(&w, maxcpus)
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };

    let mut cpus: Vec<CpuInfo> = if !possible_ids.is_empty() {
        possible_ids.iter().map(|&id| CpuInfo::new(id)).collect()
    } else {
        alloc::vec![CpuInfo::new(0)]
    };

    let present_ids = if let Some(s) = read_sys_str(sys, &sysroot, "/sys/devices/system/cpu/present") {
        let (w, rc) = cpulist_parse(s.as_bytes(), maxcpus, true);
        if rc == 0 {
            mask_to_ids(&w, maxcpus)
        } else {
            cpus.iter().map(|c| c.logical_id).collect()
        }
    } else {
        cpus.iter().map(|c| c.logical_id).collect()
    };
    let present_set: BTreeSet<usize> = present_ids.iter().copied().collect();

    let online_str = read_sys_str(sys, &sysroot, "/sys/devices/system/cpu/online");
    let has_online_file = online_str.is_some();
    let online_ids = if let Some(s) = online_str {
        let (w, rc) = cpulist_parse(s.as_bytes(), maxcpus, true);
        if rc == 0 {
            mask_to_ids(&w, maxcpus)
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

    let (mut cputypes, ecaches) = parse_cpuinfo(sys, &sysroot, &mut cpus);
    if cputypes.is_empty() {
        cputypes.push(CpuType::new());
        for c in cpus.iter_mut() {
            c.type_idx = Some(0);
        }
    }

    let default_ti = cpus
        .iter()
        .find(|c| present_set.contains(&c.logical_id) && c.type_idx.is_some())
        .and_then(|c| c.type_idx)
        .unwrap_or(0);

    // Extra arch info on default cputype
    if let Some(d) = read_sys_str(sys, &sysroot, "/sys/devices/system/cpu/dispatching") {
        if let Ok(v) = d.parse::<i32>() {
            cputypes[default_ti].dispatching = v;
        }
    }
    if let Some(b) = read_sys_str(sys, &sysroot, "/sys/devices/system/cpu/cpufreq/boost") {
        if let Ok(v) = b.parse::<i32>() {
            cputypes[default_ti].freqboost = v;
        }
    }
    if let Ok(sysinfo_raw) = sys.read_file(&join_sys_path(&sysroot, "/proc/sysinfo")) {
        let s = String::from_utf8_lossy(&sysinfo_raw);
        for line in s.lines() {
            if let Some(rest) = line.strip_prefix("Type:") {
                cputypes[default_ti].machinetype = String::from(rest.trim());
                break;
            }
        }
    }

    // NUMA nodes
    let mut numa_nodes: Vec<(usize, Vec<u64>)> = Vec::new();
    if let Ok(entries) = sys.read_dir(&join_sys_path(&sysroot, "/sys/devices/system/node")) {
        let mut node_ids: Vec<usize> = Vec::new();
        for (name, _) in entries {
            if let Some(suffix) = name.strip_prefix(b"node") {
                if !suffix.is_empty() && suffix.iter().all(|b| b.is_ascii_digit()) {
                    if let Ok(nid) = core::str::from_utf8(suffix).unwrap_or("").parse::<usize>() {
                        node_ids.push(nid);
                    }
                }
            }
        }
        node_ids.sort_unstable();
        for nid in node_ids {
            if let Some(cmap) = read_sys_str(sys, &sysroot, &format!("/sys/devices/system/node/node{nid}/cpumap")) {
                if let Ok(w) = cpumask_parse(cmap.as_bytes(), maxcpus) {
                    numa_nodes.push((nid, w));
                    continue;
                }
            }
            if let Some(clist) = read_sys_str(sys, &sysroot, &format!("/sys/devices/system/node/node{nid}/cpulist")) {
                let (w, rc) = cpulist_parse(clist.as_bytes(), maxcpus, true);
                if rc == 0 {
                    numa_nodes.push((nid, w));
                }
            }
        }
    }

    // Hotplug online state
    let hp_online_state: i32 = read_sys_str(sys, &sysroot, "/sys/devices/system/cpu/hotplug/states")
        .and_then(|s| {
            s.lines().find_map(|line| {
                line.find(": online").and_then(|pos| {
                    line[..pos].trim().parse::<i32>().ok()
                })
            })
        })
        .unwrap_or(-1);

    // SW topology from /proc/sysinfo (s390)
    let sw_topo: Option<(usize, usize, usize, usize)> = sys
        .read_file(&join_sys_path(&sysroot, "/proc/sysinfo"))
        .ok()
        .and_then(|raw| {
            let s = String::from_utf8_lossy(&raw);
            for line in s.lines() {
                if let Some(rest) = line.strip_prefix("CPU Topology SW:") {
                    let nums: Vec<usize> = rest
                        .split_whitespace()
                        .filter_map(|t| t.parse::<usize>().ok())
                        .collect();
                    if nums.len() == 6 {
                        return Some((nums[2], nums[3], nums[4], nums[5]));
                    }
                }
            }
            None
        });

    // Per-cputype topology maps
    for (ti, ct) in cputypes.iter_mut().enumerate() {
        let mut nthreads = 0usize;
        for cpu in cpus.iter() {
            if cpu.type_idx != Some(ti) {
                continue;
            }
            let num = cpu.logical_id;
            if !path_exists(sys, &sysroot, &format!("/sys/devices/system/cpu/cpu{num}/topology/thread_siblings")) {
                continue;
            }
            if hp_online_state > 0 {
                if let Some(st_s) = read_sys_str(sys, &sysroot, &format!("/sys/devices/system/cpu/cpu{num}/hotplug/state")) {
                    if let Ok(st) = st_s.parse::<i32>() {
                        if st != hp_online_state {
                            continue;
                        }
                    }
                }
            }
            if let Some(ts) = read_sys_str(sys, &sysroot, &format!("/sys/devices/system/cpu/cpu{num}/topology/thread_siblings")) {
                if let Ok(w) = cpumask_parse(ts.as_bytes(), maxcpus) {
                    let n = cpuset_count(&w).max(1);
                    nthreads = nthreads.max(n);
                    add_cpuset_to_array(&mut ct.coremaps, w);
                }
            }
            if let Some(cs) = read_sys_str(sys, &sysroot, &format!("/sys/devices/system/cpu/cpu{num}/topology/core_siblings")) {
                if let Ok(w) = cpumask_parse(cs.as_bytes(), maxcpus) {
                    add_cpuset_to_array(&mut ct.socketmaps, w);
                }
            }
            if let Some(bs) = read_sys_str(sys, &sysroot, &format!("/sys/devices/system/cpu/cpu{num}/topology/book_siblings")) {
                if let Ok(w) = cpumask_parse(bs.as_bytes(), maxcpus) {
                    add_cpuset_to_array(&mut ct.bookmaps, w);
                }
            }
            if let Some(ds) = read_sys_str(sys, &sysroot, &format!("/sys/devices/system/cpu/cpu{num}/topology/drawer_siblings")) {
                if let Ok(w) = cpumask_parse(ds.as_bytes(), maxcpus) {
                    add_cpuset_to_array(&mut ct.drawermaps, w);
                }
            }
        }
        ct.ncores = ct.coremaps.len();
        ct.nsockets = ct.socketmaps.len();
        ct.nbooks = ct.bookmaps.len();
        ct.ndrawers = ct.drawermaps.len();
        ct.nthreads_per_core = nthreads;
        if !ct.mtid.is_empty() {
            if let Ok(x) = ct.mtid.parse::<usize>() {
                ct.nthreads_per_core = x + 1;
            }
        }
        if let Some((drw_sys, bk_drw, sck_bk, cor_sck)) = sw_topo {
            ct.ndrawers_per_system = drw_sys;
            ct.nbooks_per_drawer = bk_drw;
            ct.nsockets_per_book = sck_bk;
            ct.ncores_per_socket = cor_sck;
        } else {
            ct.ncores_per_socket = if ct.nsockets > 0 { ct.ncores / ct.nsockets } else { 0 };
            ct.nsockets_per_book = if ct.nbooks > 0 { ct.nsockets / ct.nbooks } else { 0 };
            ct.nbooks_per_drawer = if ct.ndrawers > 0 { ct.nbooks / ct.ndrawers } else { 0 };
            ct.ndrawers_per_system = ct.ndrawers;
        }
    }

    // Per-CPU IDs, freq, caches
    let mut caches: Vec<CacheEntry> = Vec::new();
    for ci in 0..cpus.len() {
        let num = cpus[ci].logical_id;
        let ti = cpus[ci].type_idx.unwrap_or(0);

        if path_exists(sys, &sysroot, &format!("/sys/devices/system/cpu/cpu{num}/topology")) {
            cpus[ci].coreid = read_sys_str(sys, &sysroot, &format!("/sys/devices/system/cpu/cpu{num}/topology/core_id"))
                .and_then(|s| s.parse::<i32>().ok())
                .unwrap_or(-1);
            cpus[ci].socketid = read_sys_str(sys, &sysroot, &format!("/sys/devices/system/cpu/cpu{num}/topology/physical_package_id"))
                .and_then(|s| s.parse::<i32>().ok())
                .unwrap_or(-1);
            cpus[ci].bookid = read_sys_str(sys, &sysroot, &format!("/sys/devices/system/cpu/cpu{num}/topology/book_id"))
                .and_then(|s| s.parse::<i32>().ok())
                .unwrap_or(-1);
            cpus[ci].drawerid = read_sys_str(sys, &sysroot, &format!("/sys/devices/system/cpu/cpu{num}/topology/drawer_id"))
                .and_then(|s| s.parse::<i32>().ok())
                .unwrap_or(-1);
        }
        if let Some(pol) = read_sys_str(sys, &sysroot, &format!("/sys/devices/system/cpu/cpu{num}/polarization")) {
            cpus[ci].polarization = match pol.as_str() {
                "vertical:low" => 1,
                "vertical:medium" => 2,
                "vertical:high" => 3,
                "horizontal" => 4,
                _ => 0,
            };
            cputypes[ti].has_polarization = true;
        }
        if let Some(addr_s) = read_sys_str(sys, &sysroot, &format!("/sys/devices/system/cpu/cpu{num}/address")) {
            if let Ok(a) = addr_s.parse::<i32>() {
                cpus[ci].address = a;
            }
            cputypes[ti].has_addresses = true;
        }
        if let Some(cfg_s) = read_sys_str(sys, &sysroot, &format!("/sys/devices/system/cpu/cpu{num}/configure")) {
            if let Ok(v) = cfg_s.parse::<i32>() {
                cpus[ci].configured = v;
            }
            cputypes[ti].has_configured = true;
        }
        if let Some(khz_s) = read_sys_str(sys, &sysroot, &format!("/sys/devices/system/cpu/cpu{num}/cpufreq/cpuinfo_max_freq")) {
            if let Ok(v) = khz_s.parse::<f64>() {
                cpus[ci].mhz_max = v / 1000.0;
            }
        }
        if let Some(khz_s) = read_sys_str(sys, &sysroot, &format!("/sys/devices/system/cpu/cpu{num}/cpufreq/cpuinfo_min_freq")) {
            if let Ok(v) = khz_s.parse::<f64>() {
                cpus[ci].mhz_min = v / 1000.0;
            }
        }
        if let Some(khz_s) = read_sys_str(sys, &sysroot, &format!("/sys/devices/system/cpu/cpu{num}/cpufreq/scaling_cur_freq")) {
            if let Ok(v) = khz_s.parse::<f64>() {
                cpus[ci].mhz_cur = v / 1000.0;
            }
        }
        if cpus[ci].mhz_min > 0.0 || cpus[ci].mhz_max > 0.0 {
            cputypes[ti].has_freq = true;
        }

        // Caches
        let mut nc = 0usize;
        while path_exists(sys, &sysroot, &format!("/sys/devices/system/cpu/cpu{num}/cache/index{nc}")) {
            nc += 1;
        }
        if nc == 0 && path_exists(sys, &sysroot, &format!("/sys/devices/system/cpu/cpu{num}/l1_icache_size")) {
            let specs: &[(u32, &str, &str)] = &[
                (1, "Instruction", "l1_i"),
                (1, "Data", "l1_d"),
                (2, "Unified", "l2_"),
            ];
            for &(lvl, kind_s, pref) in specs {
                if let Some(sz_s) = read_sys_str(sys, &sysroot, &format!("/sys/devices/system/cpu/cpu{num}/{pref}cache_size")) {
                    let sz = parse_size_suffix(&sz_s);
                    let id = caches.iter().filter(|c| c.level == lvl && c.kind == kind_s).count();
                    let name = match kind_s {
                        "Instruction" => format!("L{lvl}i"),
                        "Data" => format!("L{lvl}d"),
                        _ => format!("L{lvl}"),
                    };
                    let coh = read_sys_str(sys, &sysroot, &format!("/sys/devices/system/cpu/cpu{num}/{pref}cache_line_size"))
                        .and_then(|s| s.parse::<u32>().ok())
                        .unwrap_or(0);
                    let mut map = alloc::vec![0u64; maxcpus.div_ceil(64)];
                    rustbox_core::util_linux::bitset_set(&mut map, num);
                    caches.push(CacheEntry {
                        id,
                        name,
                        kind: String::from(kind_s),
                        level: lvl,
                        size: sz,
                        ways: 0,
                        sets: 0,
                        phy_line: 1,
                        coherency_line_size: coh,
                        sharedmap: map,
                    });
                }
            }
        } else {
            for idx in 0..nc {
                let base = format!("/sys/devices/system/cpu/cpu{num}/cache/index{idx}");
                let Some(level) = read_sys_str(sys, &sysroot, &format!("{base}/level"))
                    .and_then(|s| s.parse::<u32>().ok()) else {
                    continue;
                };
                let Some(kind) = read_sys_str(sys, &sysroot, &format!("{base}/type")) else {
                    continue;
                };
                let explicit_id = read_sys_str(sys, &sysroot, &format!("{base}/id"))
                    .and_then(|s| s.parse::<usize>().ok());
                let cid = if let Some(eid) = explicit_id {
                    eid
                } else {
                    let mut found_id = None;
                    let mut count = 0usize;
                    for existing in &caches {
                        if existing.level != level || existing.kind != kind {
                            continue;
                        }
                        if !existing.sharedmap.is_empty() && bitset_get(&existing.sharedmap, num) {
                            found_id = Some(count);
                            break;
                        }
                        count += 1;
                    }
                    found_id.unwrap_or(count)
                };
                if caches.iter().any(|c| c.id == cid && c.level == level && c.kind == kind) {
                    continue;
                }
                let name = match kind.as_str() {
                    "Data" => format!("L{level}d"),
                    "Instruction" => format!("L{level}i"),
                    _ => format!("L{level}"),
                };
                let size = read_sys_str(sys, &sysroot, &format!("{base}/size"))
                    .map(|s| parse_size_suffix(&s))
                    .unwrap_or(0);
                let ways = read_sys_str(sys, &sysroot, &format!("{base}/ways_of_associativity"))
                    .and_then(|s| s.parse::<u32>().ok())
                    .unwrap_or(0);
                let sets = read_sys_str(sys, &sysroot, &format!("{base}/number_of_sets"))
                    .and_then(|s| s.parse::<u32>().ok())
                    .unwrap_or(0);
                let phy_line = read_sys_str(sys, &sysroot, &format!("{base}/physical_line_partition"))
                    .and_then(|s| s.parse::<u32>().ok())
                    .unwrap_or(0);
                let coh = read_sys_str(sys, &sysroot, &format!("{base}/coherency_line_size"))
                    .and_then(|s| s.parse::<u32>().ok())
                    .unwrap_or(0);
                let sharedmap = read_sys_str(sys, &sysroot, &format!("{base}/shared_cpu_map"))
                    .and_then(|s| cpumask_parse(s.as_bytes(), maxcpus).ok())
                    .unwrap_or_default();
                caches.push(CacheEntry {
                    id: cid,
                    name,
                    kind,
                    level,
                    size,
                    ways,
                    sets,
                    phy_line,
                    coherency_line_size: coh,
                    sharedmap,
                });
            }
        }
    }
    caches.sort_by(|a, b| a.name.cmp(&b.name));

    if is_arm_dump(is_live, &arch, &cputypes) {
        decode_arm(&mut cputypes);
    }

    // Architecture op-modes & byteorder
    let (mut bit32, mut bit64) = (false, false);
    if is_live {
        if arch == "x86_64" || arch == "i386" || arch == "s390x" || arch == "s390" || arch == "ppc64" {
            bit32 = true;
        }
        if arch == "x86_64" || arch == "aarch64" || arch == "s390x" || arch == "ppc64" {
            bit64 = true;
        }
    }
    let def_ct = cputypes.get(default_ti);
    if let Some(ct) = def_ct {
        for fl in ct.flags.split_whitespace() {
            if matches!(fl, "lm" | "zarch" | "sun4v" | "sun4u") {
                bit32 = true;
                bit64 = true;
            }
        }
        for isa in ct.isa.split_whitespace() {
            if isa.starts_with("loongarch32") {
                bit32 = true;
            }
            if isa == "loongarch64" {
                bit64 = true;
            }
        }
    }

    let byte_order = match read_sys_str(sys, &sysroot, "/sys/kernel/cpu_byteorder").as_deref() {
        Some("little") => "Little Endian",
        Some("big") => "Big Endian",
        _ => {
            if cfg!(target_endian = "little") {
                "Little Endian"
            } else {
                "Big Endian"
            }
        }
    };

    // Cache helper for parsable / readable modes
    let unique_cache_names: Vec<String> = {
        let mut seen = BTreeSet::new();
        let mut names = Vec::new();
        for c in &caches {
            if seen.insert(c.name.clone()) {
                names.push(c.name.clone());
            }
        }
        names
    };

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
            let mut uniq: Vec<(&CacheEntry, usize, u64)> = Vec::new();
            for cname in &unique_cache_names {
                let mut total = 0u64;
                let mut cnt = 0usize;
                let mut first = None;
                for c in &caches {
                    if &c.name == cname {
                        if first.is_none() {
                            first = Some(c);
                        }
                        total += c.size;
                        cnt += 1;
                    }
                }
                if let Some(f) = first {
                    uniq.push((f, cnt, total));
                }
            }
            let table: Vec<Vec<String>> = uniq
                .iter()
                .map(|&(c, _cnt, total)| {
                    cols.iter()
                        .map(|col| match col.as_str() {
                            "NAME" => c.name.clone(),
                            "ONE-SIZE" => {
                                if bytes {
                                    format!("{}", c.size)
                                } else {
                                    String::from_utf8_lossy(&ul_size_to_human(c.size, false, false, false))
                                        .into_owned()
                                }
                            }
                            "ALL-SIZE" => {
                                if bytes {
                                    format!("{total}")
                                } else {
                                    String::from_utf8_lossy(&ul_size_to_human(total, false, false, false))
                                        .into_owned()
                                }
                            }
                            "WAYS" => if c.ways > 0 { format!("{}", c.ways) } else { String::new() },
                            "TYPE" => c.kind.clone(),
                            "LEVEL" => format!("{}", c.level),
                            "SETS" => if c.sets > 0 { format!("{}", c.sets) } else { String::new() },
                            "PHY-LINE" => if c.phy_line > 0 { format!("{}", c.phy_line) } else { String::from("1") },
                            "COHERENCY-SIZE" => if c.coherency_line_size > 0 { format!("{}", c.coherency_line_size) } else { String::new() },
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
            let compatible = col_arg.is_none();
            let cols: Vec<String> = if let Some(ref raw_c) = col_arg {
                String::from_utf8_lossy(raw_c)
                    .split(',')
                    .map(|s| s.trim().to_ascii_uppercase())
                    .filter(|s| !s.is_empty())
                    .collect()
            } else {
                alloc::vec![
                    "CPU".into(),
                    "CORE".into(),
                    "SOCKET".into(),
                    "NODE".into(),
                    "CACHE".into(),
                ]
            };

            let mut out = String::from(
                "# The following is the parsable format, which can be fed to other\n# programs. Each different item in every column has an unique ID\n# starting usually from zero.\n# ",
            );
            let mut hdr_parts: Vec<String> = Vec::new();
            for (i, c) in cols.iter().enumerate() {
                if c == "CACHE" {
                    if compatible && caches.is_empty() {
                        continue;
                    }
                    let sep = if compatible { "," } else { ":" };
                    let h = if unique_cache_names.is_empty() {
                        String::new()
                    } else {
                        unique_cache_names.join(sep)
                    };
                    if compatible && i != 0 {
                        hdr_parts.push(String::new());
                    }
                    hdr_parts.push(h);
                } else {
                    hdr_parts.push(match c.as_str() {
                        "CPU" => "CPU".into(),
                        "CORE" => "Core".into(),
                        "SOCKET" => "Socket".into(),
                        "NODE" => "Node".into(),
                        "ONLINE" => "Online".into(),
                        "MHZ" => "MHz".into(),
                        other => String::from(other),
                    });
                }
            }
            out.push_str(&hdr_parts.join(","));
            out.push('\n');

            for cpu in &cpus {
                if !present_set.is_empty() && !present_set.contains(&cpu.logical_id) {
                    continue;
                }
                let is_on = !has_online_file || online_set.contains(&cpu.logical_id);
                if (is_on && !inc_on) || (!is_on && !inc_off) {
                    continue;
                }
                let ct = cpu.type_idx.map(|ti| &cputypes[ti]);
                let mut row_parts: Vec<String> = Vec::new();
                for (i, c) in cols.iter().enumerate() {
                    if c == "CACHE" {
                        if compatible && caches.is_empty() {
                            continue;
                        }
                        if compatible && i != 0 {
                            row_parts.push(String::new());
                        }
                        let mut cids: Vec<String> = Vec::new();
                        for cname in &unique_cache_names {
                            let hit = caches.iter().find(|ca| {
                                &ca.name == cname
                                    && !ca.sharedmap.is_empty()
                                    && bitset_get(&ca.sharedmap, cpu.logical_id)
                            });
                            cids.push(hit.map(|ca| format!("{}", ca.id)).unwrap_or_default());
                        }
                        let sep = if compatible { "," } else { ":" };
                        row_parts.push(cids.join(sep));
                    } else {
                        let cell = match c.as_str() {
                            "CPU" => format!("{}", cpu.logical_id),
                            "CORE" => {
                                if physical {
                                    if cpu.coreid < 0 { "-".into() } else { format!("{}", cpu.coreid) }
                                } else if let Some(ct) = ct {
                                    cpuset_ary_idx(cpu.logical_id, &ct.coremaps)
                                        .map(|v| format!("{v}"))
                                        .unwrap_or_default()
                                } else {
                                    String::new()
                                }
                            }
                            "SOCKET" => {
                                if physical {
                                    if cpu.socketid < 0 { "-".into() } else { format!("{}", cpu.socketid) }
                                } else if let Some(ct) = ct {
                                    cpuset_ary_idx(cpu.logical_id, &ct.socketmaps)
                                        .map(|v| format!("{v}"))
                                        .unwrap_or_default()
                                } else {
                                    String::new()
                                }
                            }
                            "NODE" => {
                                numa_nodes
                                    .iter()
                                    .find(|(_, w)| bitset_get(w, cpu.logical_id))
                                    .map(|(nid, _)| format!("{nid}"))
                                    .unwrap_or_default()
                            }
                            "ONLINE" => {
                                if has_online_file {
                                    String::from(if is_on { "Y" } else { "N" })
                                } else {
                                    String::new()
                                }
                            }
                            "MHZ" => {
                                if cpu.mhz_cur > 0.0 {
                                    format!("{:.4}", cpu.mhz_cur)
                                } else {
                                    cpu.mhz.clone()
                                }
                            }
                            _ => String::new(),
                        };
                        row_parts.push(cell);
                    }
                }
                out.push_str(&row_parts.join(","));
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
            let mut rows: Vec<Vec<String>> = Vec::new();
            for cpu in &cpus {
                if !present_set.is_empty() && !present_set.contains(&cpu.logical_id) {
                    continue;
                }
                let is_on = !has_online_file || online_set.contains(&cpu.logical_id);
                if (is_on && !inc_on) || (!is_on && !inc_off) {
                    continue;
                }
                let ct = cpu.type_idx.map(|ti| &cputypes[ti]);
                let row = cols
                    .iter()
                    .map(|c| match c.as_str() {
                        "CPU" => format!("{}", cpu.logical_id),
                        "NODE" => numa_nodes
                            .iter()
                            .find(|(_, w)| bitset_get(w, cpu.logical_id))
                            .map(|(nid, _)| format!("{nid}"))
                            .unwrap_or_else(|| "-".into()),
                        "SOCKET" => {
                            if physical {
                                if cpu.socketid < 0 { "-".into() } else { format!("{}", cpu.socketid) }
                            } else if let Some(ct) = ct {
                                cpuset_ary_idx(cpu.logical_id, &ct.socketmaps)
                                    .map(|v| format!("{v}"))
                                    .unwrap_or_else(|| "-".into())
                            } else {
                                "-".into()
                            }
                        }
                        "CORE" => {
                            if physical {
                                if cpu.coreid < 0 { "-".into() } else { format!("{}", cpu.coreid) }
                            } else if let Some(ct) = ct {
                                cpuset_ary_idx(cpu.logical_id, &ct.coremaps)
                                    .map(|v| format!("{v}"))
                                    .unwrap_or_else(|| "-".into())
                            } else {
                                "-".into()
                            }
                        }
                        "ONLINE" => String::from(if is_on { "yes" } else { "no" }),
                        "MHZ" => {
                            if cpu.mhz_cur > 0.0 {
                                format!("{:.4}", cpu.mhz_cur)
                            } else {
                                cpu.mhz.clone()
                            }
                        }
                        _ => String::new(),
                    })
                    .collect();
                rows.push(row);
            }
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
                if ci + 1 == cols.len() && !right {
                    out.push_str(h);
                } else if right {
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
        OutputMode::Summary => {
            let mut rows: Vec<(String, String)> = Vec::new();
            rows.push(("Architecture:".into(), arch.clone()));
            if bit32 || bit64 {
                let op = if bit32 && bit64 {
                    "32-bit, 64-bit"
                } else if bit32 {
                    "32-bit"
                } else {
                    "64-bit"
                };
                rows.push(("CPU op-mode(s):".into(), op.into()));
            }
            if let Some(ct) = def_ct {
                if !ct.addrsz.is_empty() {
                    rows.push(("Address sizes:".into(), ct.addrsz.clone()));
                }
            }
            rows.push(("Byte Order:".into(), byte_order.into()));
            rows.push(("CPU(s):".into(), format!("{}", present_ids.len())));
            if has_online_file {
                let on_words = ids_to_words(&online_ids, maxcpus);
                let on_str = if hex_mask {
                    format!(
                        "0x{}",
                        String::from_utf8_lossy(&cpumask_create(&on_words, maxcpus))
                    )
                } else {
                    String::from_utf8_lossy(&cpulist_create(&on_words, maxcpus)).into_owned()
                };
                rows.push((
                    if hex_mask {
                        "On-line CPU(s) mask:".into()
                    } else {
                        "On-line CPU(s) list:".into()
                    },
                    on_str,
                ));
                if online_ids.len() != present_ids.len() {
                    let off_words = ids_to_words(&offline_ids, maxcpus);
                    let off_str = if hex_mask {
                        format!(
                            "0x{}",
                            String::from_utf8_lossy(&cpumask_create(&off_words, maxcpus))
                        )
                    } else {
                        String::from_utf8_lossy(&cpulist_create(&off_words, maxcpus)).into_owned()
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
            }
            if let Some(ct) = def_ct {
                if !ct.vendor.is_empty() {
                    rows.push(("Vendor ID:".into(), ct.vendor.clone()));
                }
            }

            for (ti, ct) in cputypes.iter().enumerate() {
                rows.push((
                    "Model name:".into(),
                    if ct.modelname.is_empty() {
                        String::from("-")
                    } else {
                        ct.modelname.clone()
                    },
                ));
                if !ct.machinetype.is_empty() {
                    rows.push(("Machine type:".into(), ct.machinetype.clone()));
                }
                if !ct.family.is_empty() {
                    rows.push(("CPU family:".into(), ct.family.clone()));
                }
                if !ct.model.is_empty() || !ct.revision.is_empty() {
                    let mval = if !ct.revision.is_empty() {
                        &ct.revision
                    } else {
                        &ct.model
                    };
                    rows.push(("Model:".into(), mval.clone()));
                }
                rows.push(("Thread(s) per core:".into(), format!("{}", ct.nthreads_per_core)));
                rows.push(("Core(s) per socket:".into(), format!("{}", ct.ncores_per_socket)));
                if ct.nbooks > 0 {
                    rows.push(("Socket(s) per book:".into(), format!("{}", ct.nsockets_per_book)));
                    if ct.ndrawers_per_system > 0 || ct.ndrawers > 0 {
                        rows.push(("Book(s) per drawer:".into(), format!("{}", ct.nbooks_per_drawer)));
                        let drw = if ct.ndrawers_per_system > 0 {
                            ct.ndrawers_per_system
                        } else {
                            ct.ndrawers
                        };
                        rows.push(("Drawer(s):".into(), format!("{drw}")));
                    } else {
                        let bks = if ct.nbooks_per_drawer > 0 {
                            ct.nbooks_per_drawer
                        } else {
                            ct.nbooks
                        };
                        rows.push(("Book(s):".into(), format!("{bks}")));
                    }
                } else {
                    let sck = if ct.nsockets_per_book > 0 {
                        ct.nsockets_per_book
                    } else {
                        ct.nsockets
                    };
                    rows.push(("Socket(s):".into(), format!("{sck}")));
                }
                if !ct.stepping.is_empty() {
                    rows.push(("Stepping:".into(), ct.stepping.clone()));
                }
                if !ct.microcode.is_empty() {
                    rows.push(("Microcode version:".into(), ct.microcode.clone()));
                }
                if ct.freqboost >= 0 {
                    rows.push((
                        "Frequency boost:".into(),
                        String::from(if ct.freqboost != 0 { "enabled" } else { "disabled" }),
                    ));
                }
                if !ct.dynamic_mhz.is_empty() {
                    rows.push(("CPU dynamic MHz:".into(), ct.dynamic_mhz.clone()));
                }
                if !ct.static_mhz.is_empty() {
                    rows.push(("CPU static MHz:".into(), ct.static_mhz.clone()));
                }
                if ct.has_freq {
                    let mut fmax = 0.0f64;
                    let mut fcur = 0.0f64;
                    let mut max_mhz = 0.0f64;
                    let mut min_mhz = -1.0f64;
                    for cpu in &cpus {
                        if cpu.type_idx != Some(ti) || !present_set.contains(&cpu.logical_id) {
                            continue;
                        }
                        if cpu.mhz_max > max_mhz {
                            max_mhz = cpu.mhz_max;
                        }
                        if cpu.mhz_min > 0.0 && (min_mhz < 0.0 || cpu.mhz_min < min_mhz) {
                            min_mhz = cpu.mhz_min;
                        }
                        if cpu.mhz_max > 0.0 && cpu.mhz_cur > 0.0 {
                            fmax += cpu.mhz_max;
                            fcur += cpu.mhz_cur;
                        }
                    }
                    if fcur > 0.0 && fmax > 0.0 {
                        let scal = fcur / fmax * 100.0;
                        rows.push(("CPU(s) scaling MHz:".into(), format!("{scal:.0}%")));
                    }
                    rows.push(("CPU max MHz:".into(), format!("{max_mhz:.4}")));
                    rows.push(("CPU min MHz:".into(), format!("{min_mhz:.4}")));
                }
                if !ct.bogomips.is_empty() {
                    let bm = ct
                        .bogomips
                        .parse::<f64>()
                        .map(|v| format!("{v:.2}"))
                        .unwrap_or_else(|_| ct.bogomips.clone());
                    rows.push(("BogoMIPS:".into(), bm));
                }
                if ct.dispatching >= 0 {
                    let d = if ct.dispatching == 1 { "vertical" } else { "horizontal" };
                    rows.push(("Dispatching mode:".into(), String::from(d)));
                }
                if !ct.flags.is_empty() {
                    rows.push(("Flags:".into(), ct.flags.clone()));
                }
                if is_riscv(ct) {
                    rows.push(("ISA:".into(), format_riscv_isa(&ct.isa)));
                }
            }

            let (vflag, vhv, vvendor, vtype) = detect_virtualization(sys, &sysroot, def_ct);
            if let Some(vf) = vflag {
                rows.push(("Virtualization:".into(), String::from(vf)));
            }
            if let Some(hv) = vhv {
                rows.push(("Hypervisor:".into(), hv));
            }
            if let Some(vv) = vvendor {
                rows.push(("Hypervisor vendor:".into(), String::from(vv)));
                if let Some(vt) = vtype {
                    rows.push(("Virtualization type:".into(), String::from(vt)));
                }
            }

            for cname in &unique_cache_names {
                let mut total = 0u64;
                let mut cnt = 0usize;
                for c in &caches {
                    if &c.name == cname {
                        total += c.size;
                        cnt += 1;
                    }
                }
                if total == 0 {
                    continue;
                }
                let size_s = if bytes {
                    format!("{total}")
                } else {
                    String::from_utf8_lossy(&ul_size_to_human(total, true, true, false)).into_owned()
                };
                let inst_word = if cnt == 1 { "instance" } else { "instances" };
                rows.push((format!("{cname} cache:"), format!("{size_s} ({cnt} {inst_word})")));
            }
            for ec in &ecaches {
                if ec.size == 0 {
                    continue;
                }
                let size_s = if bytes {
                    format!("{}", ec.size)
                } else {
                    String::from_utf8_lossy(&ul_size_to_human(ec.size, true, true, false)).into_owned()
                };
                rows.push((format!("{} cache:", ec.name), size_s));
            }

            if !numa_nodes.is_empty() {
                rows.push(("NUMA node(s):".into(), format!("{}", numa_nodes.len())));
                for (nid, words) in &numa_nodes {
                    let s = if hex_mask {
                        format!(
                            "0x{}",
                            String::from_utf8_lossy(&cpumask_create(words, maxcpus))
                        )
                    } else {
                        String::from_utf8_lossy(&cpulist_create(words, maxcpus)).into_owned()
                    };
                    rows.push((format!("NUMA node{nid} CPU(s):"), s));
                }
            }

            if let Ok(mut entries) = sys.read_dir(&join_sys_path(&sysroot, "/sys/devices/system/cpu/vulnerabilities")) {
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
