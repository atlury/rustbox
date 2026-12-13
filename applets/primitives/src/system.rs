// SPDX-License-Identifier: GPL-3.0-or-later
//! Reports from procfs and sysfs. Inputs are pinned before parsing.
use super::{lsblk::human, options, parse_options, stream, write_fd};
use alloc::{
    collections::BTreeMap,
    format,
    string::{String, ToString},
    vec::Vec,
};
use core::fmt::Write;
use rustbox_sys::primitives::read_limited;

fn text(input: stream::Reader) -> Result<String, String> {
    String::from_utf8(read_limited(input, 1 << 20).map_err(|_| "cannot read kernel input")?)
        .map_err(|_| "invalid kernel text".into())
}

pub(super) struct KernelTree(pub(super) stream::SearchRoots);
impl KernelTree {
    pub(super) fn open(root: &[u8]) -> Result<Self, String> {
        let (_, inputs, roots) = stream::search_inputs(&[], &[root], true)?;
        if !matches!(&inputs[..], [stream::SearchInput::Directory(0)]) {
            return Err("kernel tree unavailable".into());
        }
        Ok(Self(roots))
    }
    fn read(&self, path: &str) -> Result<String, String> {
        Ok(text(self.0.regular(0, path.as_bytes())?.open()?)?
            .trim()
            .into())
    }
    pub(super) fn ids(&self, prefix: &str) -> Result<Vec<u32>, String> {
        let mut ids: Vec<u32> = self
            .0
            .directories(0)?
            .iter()
            .filter_map(|name| {
                core::str::from_utf8(name)
                    .ok()?
                    .strip_prefix(prefix)?
                    .parse()
                    .ok()
            })
            .collect();
        ids.sort_unstable();
        if ids.is_empty() {
            return Err("empty kernel tree".into());
        }
        Ok(ids)
    }
}

pub fn free(args: &[&[u8]]) -> Result<(), String> {
    let p = options(
        args,
        &[
            (b'b', b"bytes"),
            (b'k', b"kibi"),
            (b'm', b"mebi"),
            (b'g', b"gibi"),
            (b'h', b"human"),
            (b't', b"total"),
            (b'w', b"wide"),
        ],
        false,
        &[],
    )?;
    if p.info(b"free [-bkmgh] [-tw]\n")? {
        return Ok(());
    }
    if !p.operands.is_empty() {
        return Err("unexpected operand".into());
    }
    let mut format = p.flags.iter().filter(|c| b"bkmgh".contains(c));
    let unit = *format.next().unwrap_or(&b'k');
    if format.next().is_some() {
        return Err("conflicting memory units".into());
    }
    let inputs = stream::confine(&[b"/proc/meminfo"])?;
    let info = text(inputs[0].open()?)?;
    let get = |key: &str| -> Result<u64, String> {
        info.lines()
            .find_map(|l| {
                l.strip_prefix(key)?
                    .strip_suffix(" kB")?
                    .trim()
                    .parse::<u64>()
                    .ok()?
                    .checked_mul(1024)
            })
            .ok_or_else(|| format!("missing {key}"))
    };
    let total = get("MemTotal:")?;
    let available = get("MemAvailable:")?;
    let free = get("MemFree:")?;
    let swap = get("SwapTotal:")?;
    let spare = get("SwapFree:")?;
    let used = total.saturating_sub(available);
    let swapped = swap.saturating_sub(spare);
    let buffers = get("Buffers:")?;
    let cache = get("Cached:")?.saturating_add(get("SReclaimable:")?);
    let wide = p.flags.contains(&b'w');
    let mut out = String::new();
    let mut mem = alloc::vec![total, used, free, get("Shmem:")?];
    if wide {
        mem.extend([buffers, cache]);
    } else {
        mem.push(buffers.saturating_add(cache));
    }
    mem.push(available);
    let _ = write!(out, "{:7}", "");
    for title in [
        "total",
        "used",
        "free",
        "shared",
        if wide { "buffers" } else { "buff/cache" },
        if wide { "cache" } else { "" },
        "available",
    ] {
        if !title.is_empty() {
            let _ = write!(out, "{title:>12}");
        }
    }
    out.push('\n');
    let mut row = |key: &str, values: &[u64]| {
        let _ = write!(out, "{key:<7}");
        for &v in values {
            let count = match unit {
                b'h' => human(v),
                b'b' => v.to_string(),
                b'm' => (v >> 20).to_string(),
                b'g' => (v >> 30).to_string(),
                _ => (v >> 10).to_string(),
            };
            let _ = write!(out, " {count:>11}");
        }
        out.push('\n');
    };
    row("Mem:", &mem);
    row("Swap:", &[swap, swapped, spare]);
    if p.flags.contains(&b't') {
        row(
            "Total:",
            &[
                total.saturating_add(swap),
                used.saturating_add(swapped),
                free.saturating_add(spare),
            ],
        );
    }
    write_fd(1, out.as_bytes())
}

pub fn lsmem(args: &[&[u8]]) -> Result<(), String> {
    let p = options(
        args,
        &[
            (b'a', b"all"),
            (b'b', b"bytes"),
            (b'n', b"noheadings"),
            (b'r', b"raw"),
            (b'o', b"output"),
            (128, b"summary"),
        ],
        false,
        &[b'o', 128],
    )?;
    if p.info(
        b"lsmem [-abnr] [-o RANGE,SIZE,STATE,REMOVABLE,BLOCK] [--summary=only|never|always]\n",
    )? {
        return Ok(());
    }
    if !p.operands.is_empty() {
        return Err("unexpected operand".into());
    }
    let has = |flag| p.flags.contains(&flag);
    let get = |flag| p.values.iter().rev().find(|v| v.0 == flag).map(|v| v.1);
    let summary = get(128).unwrap_or(if has(b'r') { b"never" } else { b"always" });
    if !matches!(summary, b"never" | b"always" | b"only") {
        return Err("invalid summary mode".into());
    }
    let columns = core::str::from_utf8(get(b'o').unwrap_or(b"RANGE,SIZE,STATE,REMOVABLE,BLOCK"))
        .map_err(|_| "invalid columns")?;
    let root = KernelTree::open(b"/sys/devices/system/memory")?;
    let unit = u64::from_str_radix(&root.read("block_size_bytes")?, 16)
        .map_err(|_| "invalid memory block size")?;
    if !unit.is_power_of_two() {
        return Err("invalid memory block size".into());
    }
    let mut groups: Vec<(u64, u64, bool, bool)> = Vec::new();
    let mut totals = [0u64; 2];
    for id in root.ids("memory")? {
        let online = match root.read(&format!("memory{id}/state"))?.as_str() {
            "online" => true,
            "offline" => false,
            _ => return Err("transient memory state".into()),
        };
        let removable = root.read(&format!("memory{id}/removable"))? == "1";
        let i = u64::from(id);
        let total = &mut totals[online as usize];
        *total = total.checked_add(unit).ok_or("memory size overflow")?;
        if !has(b'a')
            && let Some((_, end, o, r)) = groups.last_mut()
            && i == *end + 1
            && online == *o
            && removable == *r
        {
            *end = i;
        } else {
            groups.push((i, i, online, removable));
        }
    }
    let size = |n: u64| if has(b'b') { n.to_string() } else { human(n) };
    let mut out = String::new();
    if summary != b"only" {
        if !has(b'n') {
            let _ = writeln!(out, "{}", columns.replace(',', " "));
        }
        for (lo, hi, online, removable) in groups {
            let end = (hi + 1).checked_mul(unit).ok_or("memory range overflow")? - 1;
            for (idx, col) in columns.split(',').enumerate() {
                if idx > 0 {
                    out.push(' ');
                }
                match col {
                    "BLOCK" => {
                        let _ = write!(out, "{lo}");
                        if lo != hi {
                            let _ = write!(out, "-{hi}");
                        }
                    }
                    "RANGE" => {
                        let _ = write!(out, "0x{:016x}-0x{end:016x}", lo * unit);
                    }
                    "SIZE" => out.push_str(&size((hi - lo + 1) * unit)),
                    "STATE" => out.push_str(if online { "online" } else { "offline" }),
                    "REMOVABLE" => out.push_str(if removable { "yes" } else { "no" }),
                    _ => return Err("unsupported lsmem column".into()),
                }
            }
            out.push('\n');
        }
    }
    if summary != b"never" {
        if !out.is_empty() {
            out.push('\n');
        }
        for (label, n) in [
            ("Memory block size", unit),
            ("Total online memory", totals[1]),
            ("Total offline memory", totals[0]),
        ] {
            let _ = writeln!(out, "{label}: {}", size(n));
        }
    }
    write_fd(1, out.as_bytes())
}

fn cpu_in(id: u32, ranges: &str) -> Result<bool, String> {
    for range in ranges.split(',') {
        let (a, b) = range.split_once('-').unwrap_or((range, range));
        let parse = |s: &str| s.parse::<u32>().map_err(|_| "invalid cpu list");
        if (parse(a)?..=parse(b)?).contains(&id) {
            return Ok(true);
        }
    }
    Ok(false)
}

pub fn lscpu(args: &[&[u8]]) -> Result<(), String> {
    let p = parse_options(
        args,
        &[
            (b'p', b"parse"),
            (b'e', b"extended"),
            (b'a', b"all"),
            (b'b', b"online"),
            (b'c', b"offline"),
            (b'r', b"raw"),
        ],
        false,
        &[],
        b"pe",
        b"pe",
    )?;
    if p.info(b"lscpu [-p[=CPU,CORE,SOCKET,ONLINE]|-e[=COLUMNS]] [-abc]\n")? {
        return Ok(());
    }
    let has = |key| p.flags.contains(&key);
    if !p.operands.is_empty()
        || has(b'p') && has(b'e')
        || p.flags.iter().filter(|k| b"abc".contains(k)).count() > 1
    {
        return Err("invalid lscpu arguments".into());
    }
    let root = KernelTree::open(b"/sys/devices/system/cpu")?;
    let online = root.read("online")?;
    let present = root.read("present")?;
    let list = has(b'e') || has(b'p');
    let mut out = String::new();
    let arg = p.values.last().map_or(b"".as_slice(), |v| v.1);
    let arg = arg.strip_prefix(b"=").unwrap_or(arg);
    let cols = if arg.is_empty() {
        String::from("CPU,CORE,SOCKET,ONLINE")
    } else {
        core::str::from_utf8(arg)
            .map_err(|_| "invalid columns")?
            .to_ascii_uppercase()
    };
    if has(b'p') {
        let _ = writeln!(out, "# {cols}");
    }
    if has(b'e') {
        let _ = writeln!(out, "{}", cols.replace(',', " "));
    }
    let mut sockets = BTreeMap::new();
    let mut cores = BTreeMap::new();
    let mut total = 0;
    for id in root.ids("cpu")? {
        if !cpu_in(id, &present)? {
            continue;
        }
        total += 1;
        let up = cpu_in(id, &online)?;
        let field = |key: &str| root.read(&format!("cpu{id}/topology/{key}"));
        let mut core = String::new();
        let mut socket = String::new();
        if up {
            let pkg = field("physical_package_id")?;
            let n = sockets.len();
            socket = sockets.entry(pkg.clone()).or_insert(n).to_string();
            let key = (pkg, field("core_id")?);
            let n = cores.len();
            core = cores.entry(key).or_insert(n).to_string();
        }
        if !list
            || (has(b'c') && up)
            || (!up && (has(b'b') || has(b'p') && !has(b'a') && !has(b'c')))
        {
            continue;
        }
        for (i, col) in cols.split(',').enumerate() {
            if i != 0 {
                out.push(if has(b'p') { ',' } else { ' ' });
            }
            match col {
                "CPU" => out.push_str(&id.to_string()),
                "CORE" => out.push_str(&core),
                "SOCKET" => out.push_str(&socket),
                "ONLINE" => out.push_str(match (has(b'p'), up) {
                    (true, true) => "Y",
                    (true, false) => "N",
                    (false, true) => "yes",
                    (false, false) => "no",
                }),
                _ => return Err("unsupported lscpu column".into()),
            }
        }
        out.push('\n');
    }
    if !list {
        if has(b'a') || has(b'b') || has(b'c') {
            return Err("select a CPU report".into());
        }
        let arch = if cfg!(target_arch = "aarch64") {
            "aarch64"
        } else {
            "x86_64"
        };
        let _ = writeln!(
            out,
            "Architecture: {arch}\nCPU(s): {total}\nOn-line CPU(s) list: {online}\nSocket(s): {}\nOnline core(s): {}",
            sockets.len(),
            cores.len()
        );
    }
    write_fd(1, out.as_bytes())
}
