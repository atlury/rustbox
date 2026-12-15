// SPDX-License-Identifier: GPL-3.0-or-later
//! Reports from procfs and sysfs. Inputs are pinned before parsing.
use super::{lsblk::human, options, parse_options, stream, write_fd};
use alloc::{
    format,
    string::{String, ToString},
    vec::Vec,
};
use core::fmt::Write;
use rustbox_core::fxhash::FxMap;
use rustbox_sys::primitives::read_limited;

pub(super) fn text(input: stream::Reader) -> Result<String, String> {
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
    pub(super) fn read(&self, path: &str) -> Result<String, String> {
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

fn memory(info: &str, key: &str) -> Result<u64, String> {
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
}

pub(super) fn positive(bytes: &[u8]) -> Result<u32, String> {
    core::str::from_utf8(bytes)
        .ok()
        .and_then(|s| s.parse().ok())
        .filter(|n| *n > 0)
        .ok_or_else(|| "expected positive integer".into())
}

// None means keep sampling until interrupted. No final sleep for finite counts.
pub(super) fn samples(
    names: &[&[u8]],
    delay: (u64, u32),
    count: Option<u64>,
    mut report: impl FnMut(&[stream::Operand], u64) -> Result<(), String>,
) -> Result<(), String> {
    use rustbox_sys::primitives::{Access, Sys};
    if count == Some(1) {
        return report(&stream::confine(names)?, 0);
    }
    let sys = Sys::confine(Access::Env)?;
    let inputs = stream::samples(names)?;
    for i in 0..count.unwrap_or(u64::MAX) {
        if i > 0 {
            sys.nanosleep(delay.0, delay.1)
                .map_err(|_| "cannot wait for sample")?;
        }
        report(&inputs, i)?;
    }
    Ok(())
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
            (b's', b"seconds"),
            (b'c', b"count"),
        ],
        false,
        b"sc",
    )?;
    if p.info(b"free [-bkmgh] [-tw] [-s SECONDS] [-c COUNT]\n")? {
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
    let mut count = (!p.flags.contains(&b's')).then_some(1);
    let mut delay = (1, 0);
    for &(key, v) in &p.values {
        if key == b'c' {
            count = Some(u64::from(positive(v)?));
        } else {
            let prefixed;
            let value = if v.starts_with(b".") {
                prefixed = [b"0".as_slice(), v].concat();
                &prefixed[..]
            } else {
                v
            };
            let (s, ns) = rustbox_core::tz_datetime::parse_epoch_seconds(value)
                .filter(|&d| d > (0, 0))
                .ok_or("invalid interval")?;
            delay = (s as u64, ns as u32);
        }
    }
    samples(&[b"/proc/meminfo"], delay, count, |inputs, i| {
        let info = text(inputs[0].open()?)?;
        if i > 0 {
            write_fd(1, b"\n")?;
        }
        free_report(&info, unit, &p.flags)
    })
}

fn free_report(info: &str, unit: u8, flags: &[u8]) -> Result<(), String> {
    let get = |key| memory(info, key);
    let total = get("MemTotal:")?;
    let available = get("MemAvailable:")?;
    let free = get("MemFree:")?;
    let swap = get("SwapTotal:")?;
    let spare = get("SwapFree:")?;
    let used = total.saturating_sub(available);
    let swapped = swap.saturating_sub(spare);
    let buffers = get("Buffers:")?;
    let cache = get("Cached:")?.saturating_add(get("SReclaimable:")?);
    let wide = flags.contains(&b'w');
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
    if flags.contains(&b't') {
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
    let mut sockets = FxMap::new();
    let mut cores = FxMap::new();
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
            socket = sockets.get_or_insert_with(pkg.clone(), || n).to_string();
            let key = (pkg, field("core_id")?);
            let n = cores.len();
            core = cores.get_or_insert_with(key, || n).to_string();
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

pub fn sysctl(args: &[&[u8]]) -> Result<(), String> {
    let p = options(
        args,
        &[(b'n', b"values"), (b'N', b"names"), (b'b', b"binary")],
        false,
        b"",
    )?;
    if p.info(b"sysctl [-n|-N|-b] NAME... (read only)\n")? {
        return Ok(());
    }
    let flag = |k| p.flags.contains(&k);
    if p.operands.is_empty() || flag(b'N') && (flag(b'n') || flag(b'b')) {
        return Err("expected sysctl names and one output format".into());
    }
    let tree = KernelTree::open(b"/proc/sys")?;
    let flip = |path: &mut [u8]| {
        for c in path {
            *c = match *c {
                b'.' => b'/',
                b'/' => b'.',
                c => c,
            };
        }
    };
    let mut failed = false;
    for key in p.operands {
        // The first separator selects dotted or slash notation. In dotted
        // notation a slash stands for a literal dot in an interface name.
        let mut path = key.to_vec();
        if path.iter().find(|&&c| c == b'.' || c == b'/') == Some(&b'.') {
            flip(&mut path);
        }
        if path
            .split(|&c| c == b'/')
            .any(|s| s.is_empty() || s == b"." || s == b"..")
            || path.iter().any(|&c| c == b'=' || c.is_ascii_control())
        {
            return Err("invalid sysctl key".into());
        }
        let input = match tree.0.regular(0, &path) {
            Ok(f) => f,
            Err(e) => {
                write_fd(
                    2,
                    format!("sysctl: {}: {e}\n", String::from_utf8_lossy(key)).as_bytes(),
                )?;
                failed = true;
                continue;
            }
        };
        if flag(b'N') {
            flip(&mut path);
            write_fd(1, &path)?;
            write_fd(1, b"\n")?;
            continue;
        }
        let value = read_limited(input.open()?, 1 << 20).map_err(|_| "cannot read sysctl")?;
        if !flag(b'n') && !flag(b'b') {
            flip(&mut path);
            write_fd(1, &path)?;
            write_fd(1, b" = ")?;
        }
        write_fd(1, value.strip_suffix(b"\n").unwrap_or(&value))?;
        if !flag(b'b') {
            write_fd(1, b"\n")?;
        }
    }
    if failed {
        stream::exit(1)
    }
    Ok(())
}

pub(super) fn counter<'a>(s: &'a str, key: &str) -> Result<&'a str, String> {
    s.lines()
        .find_map(|l| l.strip_prefix(key)?.strip_prefix(' '))
        .map(str::trim)
        .ok_or_else(|| format!("missing {key}"))
}

pub fn vmstat(args: &[&[u8]]) -> Result<(), String> {
    use rustbox_sys::primitives::{Access, Sys};
    let p = options(
        args,
        &[
            (b'f', b"forks"),
            (b's', b"stats"),
            (b'n', b"one-header"),
            (b'y', b"no-first"),
        ],
        false,
        b"",
    )?;
    if p.info(b"vmstat [-f|-s] | [-n] [-y] [DELAY [COUNT]]\n")? {
        return Ok(());
    }
    let special = p.flags.iter().any(|k| matches!(k, b'f' | b's'));
    let skip = u64::from(p.flags.contains(&b'y'));
    if special && (!p.operands.is_empty() || p.flags.len() != 1) {
        return Err("expected one report".into());
    }
    let (delay, count) = match p.operands.as_slice() {
        [] if skip == 0 => (1, Some(1)),
        [d] => (positive(d)?, None),
        [d, n] => (positive(d)?, Some(u64::from(positive(n)?) + skip)),
        _ => return Err("expected delay and optional count".into()),
    };
    let page = Sys::confine(Access::Env)?.page_size() as u128;
    let mut previous = ([0; 10], [0; 7]);
    samples(
        &[
            b"/proc/stat",
            b"/proc/meminfo",
            b"/proc/vmstat",
            b"/proc/uptime",
        ],
        (delay.into(), 0),
        count,
        |inputs, i| {
            let header =
                i == skip || (!p.flags.contains(&b'n') && i >= skip && (i - skip) % 20 == 0);
            vm_report(inputs, &p.flags, page, &mut previous, i >= skip, header)
        },
    )
}

pub(super) fn delta<const N: usize>(last: &mut [u128; N], now: [u128; N]) -> [u128; N] {
    let before = core::mem::replace(last, now);
    core::array::from_fn(|i| now[i].saturating_sub(before[i]))
}

fn vm_report(
    inputs: &[stream::Operand],
    flags: &[u8],
    page: u128,
    previous: &mut ([u128; 10], [u128; 7]),
    emit: bool,
    header: bool,
) -> Result<(), String> {
    let read = |i: usize| text(inputs[i].open()?);
    let stat = read(0)?;
    let val = |s: &str| {
        s.parse::<u64>()
            .map(u128::from)
            .map_err(|_| String::from("invalid counter"))
    };
    let number = |key| {
        val(counter(&stat, key)?
            .split_ascii_whitespace()
            .next()
            .unwrap_or(""))
    };
    let forks = number("processes")?;
    if flags.contains(&b'f') {
        return write_fd(1, format!("{forks:13} forks\n").as_bytes());
    }
    let info = read(1)?;
    let mem = |key| memory(&info, key).map(|n| n / 1024);
    let vm = read(2)?;
    let count = |key| val(counter(&vm, key)?);
    let (total, free, buff, cache) = (
        mem("MemTotal:")?,
        mem("MemFree:")?,
        mem("Buffers:")?,
        mem("Cached:")? + mem("SReclaimable:")?,
    );
    let (swap, spare) = (mem("SwapTotal:")?, mem("SwapFree:")?);
    let used = swap.saturating_sub(spare);
    let (pi, po, si, so) = (
        count("pgpgin")?,
        count("pgpgout")?,
        count("pswpin")?,
        count("pswpout")?,
    );
    let (intr, ctxt) = (number("intr")?, number("ctxt")?);
    let mut ticks = counter(&stat, "cpu")?.split_ascii_whitespace();
    let mut cpu = [0u128; 10];
    for n in &mut cpu {
        *n = val(ticks.next().ok_or("missing CPU time")?)?;
    }
    let mut out = String::new();
    if flags.contains(&b's') {
        for (n, label) in [
            (total, "total memory"),
            (total.saturating_sub(mem("MemAvailable:")?), "used memory"),
            (mem("Active:")?, "active memory"),
            (mem("Inactive:")?, "inactive memory"),
            (free, "free memory"),
            (buff, "buffer memory"),
            (cache, "swap cache"),
            (swap, "total swap"),
            (used, "used swap"),
            (spare, "free swap"),
        ] {
            let _ = writeln!(out, "{n:13} K {label}");
        }
        for (n, label) in cpu.iter().zip([
            "non-nice user",
            "nice user",
            "system",
            "idle",
            "IO-wait",
            "IRQ",
            "softirq",
            "stolen",
            "non-nice guest",
            "nice guest",
        ]) {
            let _ = writeln!(out, "{n:13} {label} cpu ticks");
        }
        for (n, label) in [
            (pi, "K paged in"),
            (po, "K paged out"),
            (si, "pages swapped in"),
            (so, "pages swapped out"),
            (intr, "interrupts"),
            (ctxt, "CPU context switches"),
            (number("btime")?, "boot time"),
            (forks, "forks"),
        ] {
            let _ = writeln!(out, "{n:13} {label}");
        }
    } else {
        let uptime = read(3)?;
        let (secs, frac) = uptime
            .split_ascii_whitespace()
            .next()
            .and_then(|s| s.split_once('.'))
            .ok_or("missing uptime")?;
        if frac.len() != 2 {
            return Err("expected centiseconds".into());
        }
        let cpu = delta(&mut previous.0, cpu);
        let now = val(secs)? * 100 + val(frac)?;
        let [elapsed, si, so, pi, po, intr, ctxt] =
            delta(&mut previous.1, [now, si, so, pi, po, intr, ctxt]);
        if !emit {
            return Ok(());
        }
        if elapsed == 0 {
            return Err("no elapsed time".into());
        }
        let rate = |n: u128| (100 * n + elapsed / 2) / elapsed;
        // Guest ticks are already included in the first two fields.
        let sum = cpu[..8].iter().sum::<u128>().max(1);
        let percent = |n: u128| (100 * n + sum / 2) / sum;
        let [user, nice, sys, idle, wait, irq, soft, steal, guest, gnice] = cpu;
        let gu = guest + gnice;
        let r = number("procs_running")?.saturating_sub(1);
        let b = number("procs_blocked")?;
        if header {
            out.push_str("procs -----------memory---------- ---swap-- -----io---- -system-- -------cpu-------\n r  b   swpd   free   buff  cache   si   so    bi    bo   in   cs us sy id wa st gu\n");
        }
        let _ = writeln!(
            out,
            "{r:2} {b:2} {used:6} {free:6} {buff:6} {cache:6} {:4} {:4} {:5} {:5} {:4} {:4} {:2} {:2} {:2} {:2} {:2} {:2}",
            rate(si * (page / 1024)),
            rate(so * (page / 1024)),
            rate(pi),
            rate(po),
            rate(intr),
            rate(ctxt),
            percent((user + nice).saturating_sub(gu)),
            percent(sys + irq + soft),
            percent(idle),
            percent(wait),
            percent(steal),
            percent(gu)
        );
    }
    write_fd(1, out.as_bytes())
}
