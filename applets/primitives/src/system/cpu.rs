// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
use crate::scheduler::{mask, show};
use alloc::{collections::BTreeMap, vec};
use rustbox_core::fxhash::{FxMap, FxSet};

#[derive(Default)]
struct Cache {
    ids: FxMap<usize, u32>,
    seen: FxSet<u32>,
    size: u64,
    total: u64,
    ways: Option<u32>,
}

fn caches(
    root: &KernelTree,
    path: &str,
    id: usize,
    all: &mut BTreeMap<String, Cache>,
) -> Result<(), String> {
    for i in 0..256 {
        let read = |k: &str| root.read(&format!("{path}cpu{id}/cache/index{i}/{k}"));
        let Ok(level) = read("level") else { break };
        let level = level.parse::<u8>().map_err(|_| "invalid cache level")?;
        let kind = match read("type")?.as_str() {
            "Data" => "d",
            "Instruction" => "i",
            "Unified" => "",
            _ => continue,
        };
        let c = all.entry(format!("L{level}{kind}")).or_default();
        let idx = if let Ok(n) = read("id") {
            n.parse().map_err(|_| "invalid cache id")?
        } else {
            let map = read("shared_cpu_map")?;
            let mut words = vec![0; map.len() / 16 + 1];
            mask(&mut words, false, map.as_bytes())?;
            words
                .iter()
                .enumerate()
                .find_map(|(i, w)| (*w != 0).then(|| i as u32 * 64 + w.trailing_zeros()))
                .ok_or("empty cache map")?
        };
        c.ids.insert(id, idx);
        if c.seen.insert(idx) {
            let size = read("size")?;
            let (n, scale) = match size.as_bytes().last() {
                Some(b'K') => (&size[..size.len() - 1], 1024),
                Some(b'M') => (&size[..size.len() - 1], 1 << 20),
                _ => (size.as_str(), 1),
            };
            c.size = n
                .parse::<u64>()
                .ok()
                .and_then(|n| n.checked_mul(scale))
                .ok_or("invalid cache size")?;
            c.total = c.total.checked_add(c.size).ok_or("cache size overflow")?;
            c.ways = read("ways_of_associativity")
                .ok()
                .and_then(|s| s.parse().ok());
        }
    }
    Ok(())
}

pub fn lscpu(args: &[&[u8]]) -> Result<(), String> {
    let p = parse_options(
        args,
        &[
            (b'p', b"parse"),
            (b'e', b"extended"),
            (b'C', b"caches"),
            (b'a', b"all"),
            (b'b', b"online"),
            (b'c', b"offline"),
            (b'r', b"raw"),
            (b's', b"sysroot"),
            (b'x', b"hex"),
            (b'J', b"json"),
            (b'B', b"bytes"),
        ],
        false,
        b"s",
        b"peC",
        b"peC",
    )?;
    if p.info(b"lscpu [-s ROOT] [-x] [-p[=COLUMNS]|-e[=COLUMNS]|-C[=COLUMNS]] [-abc] [-JB]\n")? {
        return Ok(());
    }
    let has = |k| p.flags.contains(&k);
    let (cache, json, csv) = (has(b'C'), has(b'J'), has(b'p'));
    let list = csv || has(b'e');
    let filters = p.flags.iter().filter(|k| b"abc".contains(k)).count();
    if !p.operands.is_empty()
        || p.flags.iter().filter(|k| b"peC".contains(k)).count() > 1
        || filters > usize::from(list)
        || json && (csv || !list && !cache)
    {
        return Err("invalid lscpu arguments".into());
    }
    let arg = p
        .values
        .iter()
        .rev()
        .find(|v| v.0 != b's')
        .map_or(b"".as_slice(), |v| v.1);
    let arg = arg.strip_prefix(b"=").unwrap_or(arg);
    let cols = if arg.is_empty() {
        if cache {
            "NAME,ONE-SIZE,ALL-SIZE,WAYS"
        } else {
            "CPU,CORE,SOCKET,ONLINE"
        }
        .into()
    } else {
        core::str::from_utf8(arg)
            .map_err(|_| "invalid columns")?
            .to_ascii_uppercase()
    };
    let need = |col: &str| cols.split(',').any(|k| k == col);
    let mut mhz = FxMap::new();
    let (root, path, info) = if let Some((_, dir)) = p.values.iter().rev().find(|v| v.0 == b's') {
        let root = KernelTree::open(dir)?;
        let info = if need("MHZ") {
            root.read("proc/cpuinfo")?
        } else {
            String::new()
        };
        (root, "sys/devices/system/cpu/", info)
    } else {
        let cpu = b"/sys/devices/system/cpu";
        if need("MHZ") {
            let (inputs, _, roots) = stream::search_inputs(&[b"/proc/cpuinfo"], &[cpu], true)?;
            (KernelTree(roots), "", text(inputs[0].open()?)?)
        } else {
            (KernelTree::open(cpu)?, "", String::new())
        }
    };
    let mut processor = None;
    for (k, v) in info.lines().filter_map(|s| s.split_once(':')) {
        match k.trim() {
            "processor" => processor = v.trim().parse::<usize>().ok(),
            "cpu MHz" => {
                let value = v.trim();
                let (whole, frac) = value.split_once('.').unwrap_or((value, ""));
                if let (Some(id), Ok(n)) = (processor, whole.parse::<u32>())
                    && frac.bytes().all(|d| d.is_ascii_digit())
                {
                    mhz.insert(id, format!("{n}.{frac:0<4.4}"));
                }
            }
            _ => (),
        }
    }
    let present = root.read(&format!("{path}present"))?;
    let online = root.read(&format!("{path}online"))?;
    let last = present
        .split([',', '-'])
        .filter_map(|s| s.parse::<usize>().ok())
        .max()
        .filter(|&n| n < 1 << 20)
        .ok_or("invalid CPU list")?;
    let mut all = vec![0; last / 64 + 1];
    let mut up = all.clone();
    mask(&mut all, true, present.as_bytes())?;
    if !online.is_empty() {
        mask(&mut up, true, online.as_bytes())?
    }
    let bit = |set: &[u64], i: usize| set[i / 64] & (1 << (i % 64)) != 0;
    let mut levels = BTreeMap::new();
    let (mut cores, mut sockets) = (FxMap::new(), FxMap::new());
    let mut cpus = Vec::new();
    let mut total = 0;
    for id in (0..=last).filter(|&i| bit(&all, i)) {
        total += 1;
        let on = bit(&up, id);
        if cache || need("CACHE") {
            caches(&root, path, id, &mut levels)?
        }
        let field = |k: &str| root.read(&format!("{path}cpu{id}/topology/{k}"));
        let mut pair = None;
        if on && (need("CORE") || need("SOCKET")) {
            let pkg = field("physical_package_id");
            if path.is_empty() || pkg.is_ok() {
                let pkg = pkg?;
                let n = sockets.len();
                let socket = *sockets.get_or_insert_with(pkg.clone(), || n);
                let n = cores.len();
                let core = *cores.get_or_insert_with((pkg, field("core_id")?), || n);
                pair = Some((core, socket))
            }
        }
        if list && !(has(b'c') && on || !on && (has(b'b') || csv && filters == 0)) {
            cpus.push((id, on, pair))
        }
    }
    let mut out = String::new();
    if !list && !cache {
        if path.is_empty() {
            let _ = writeln!(
                out,
                "Architecture: {}",
                if cfg!(target_arch = "aarch64") {
                    "aarch64"
                } else {
                    "x86_64"
                }
            );
        }
        let _ = writeln!(out, "CPU(s): {total}");
        for (w, u) in all.iter_mut().zip(&up) {
            *w &= !*u
        }
        for (label, set) in [("On", &up), ("Off", &all)] {
            let hex = has(b'x');
            let value = if label == "On" && !hex {
                online.clone()
            } else {
                show(set, !hex)
            };
            if !value.is_empty() {
                let _ = writeln!(
                    out,
                    "{label}-line CPU(s) {}: {value}",
                    if hex { "mask" } else { "list" }
                );
            }
        }
        if cores.len() != 0 {
            let _ = writeln!(
                out,
                "Socket(s): {}\nOnline core(s): {}",
                sockets.len(),
                cores.len()
            );
        }
        return write_fd(1, out.as_bytes());
    }
    let key = levels.keys().cloned().collect::<Vec<_>>().join(":");
    let header = if key.is_empty() {
        cols.clone()
    } else {
        cols.replace("CACHE", &key)
    };
    let sep = if csv { "," } else { " " };
    if json {
        let _ = write!(out, "{{\"{}\":[", if cache { "caches" } else { "cpus" });
    } else {
        if csv {
            out.push_str("# ")
        }
        out.push_str(&header.replace(',', sep));
        out.push('\n')
    }
    let numeric = cpus.iter().all(|(id, ..)| mhz.contains_key(id));
    let mut row = |cells: Vec<String>| {
        if json {
            if out.ends_with('}') {
                out.push(',')
            }
            out.push('{')
        }
        for (i, ((col, title), value)) in cols
            .split(',')
            .zip(header.split(','))
            .zip(cells)
            .enumerate()
        {
            if i > 0 {
                out.push_str(if json { "," } else { sep })
            }
            if json {
                let _ = write!(out, "\"{}\":", title.to_ascii_lowercase());
                match col {
                    "CPU" | "SOCKET" | "CORE" | "WAYS" => {
                        out.push_str(if value.is_empty() || value == "-" {
                            "null"
                        } else {
                            &value
                        })
                    }
                    "ONLINE" => out.push_str(if value == "yes" { "true" } else { "false" }),
                    "MHZ" if numeric => out.push_str(&value),
                    _ => {
                        let _ = write!(out, "\"{value}\"");
                    }
                }
            } else {
                out.push_str(&value)
            }
        }
        out.push(if json { '}' } else { '\n' })
    };
    if cache {
        let size = |n: u64| if has(b'B') { n.to_string() } else { human(n) };
        for (name, c) in &levels {
            let mut cells = Vec::new();
            for k in cols.split(',') {
                cells.push(match k {
                    "NAME" => name.clone(),
                    "ALL-SIZE" => size(c.total),
                    "ONE-SIZE" => size(c.size),
                    "WAYS" => c.ways.map_or("-".into(), |n| n.to_string()),
                    _ => return Err("unsupported cache column".into()),
                })
            }
            row(cells)
        }
    } else {
        for (id, on, pair) in cpus {
            let mut cells = Vec::new();
            for k in cols.split(',') {
                cells.push(match k {
                    "CPU" => id.to_string(),
                    "CORE" | "SOCKET" => pair.map_or(String::new(), |(a, b)| {
                        if k == "CORE" { a } else { b }.to_string()
                    }),
                    "ONLINE" => match (csv, on) {
                        (true, true) => "Y",
                        (true, false) => "N",
                        (false, true) => "yes",
                        _ => "no",
                    }
                    .into(),
                    "MHZ" => mhz.get(&id).cloned().unwrap_or("-".into()),
                    "CACHE" => levels
                        .values()
                        .map(|c| c.ids.get(&id).map_or("-".into(), |n| n.to_string()))
                        .collect::<Vec<String>>()
                        .join(":"),
                    _ => return Err("unsupported lscpu column".into()),
                })
            }
            row(cells)
        }
    }
    if json {
        out.push_str("]}\n")
    }
    write_fd(1, out.as_bytes())
}
