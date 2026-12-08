// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::diag::{format_error, short_program_name};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    format_ul_version, parse_ul_s32_or_err, scols_column_width, swap_make_flags, ul_size_to_human,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const SPECS: [OptSpec<'static>; 19] = [
    OptSpec { long: "all", short: Some(b'a'), arg_kind: OptArgKind::None, val: b'a' as i32 },
    OptSpec { long: "discard", short: Some(b'd'), arg_kind: OptArgKind::Optional, val: b'd' as i32 },
    OptSpec { long: "ifexists", short: Some(b'e'), arg_kind: OptArgKind::None, val: b'e' as i32 },
    OptSpec { long: "fixpgsz", short: Some(b'f'), arg_kind: OptArgKind::None, val: b'f' as i32 },
    OptSpec { long: "options", short: Some(b'o'), arg_kind: OptArgKind::Required, val: b'o' as i32 },
    OptSpec { long: "priority", short: Some(b'p'), arg_kind: OptArgKind::Required, val: b'p' as i32 },
    OptSpec { long: "summary", short: Some(b's'), arg_kind: OptArgKind::None, val: b's' as i32 },
    OptSpec { long: "fstab", short: Some(b'T'), arg_kind: OptArgKind::Required, val: b'T' as i32 },
    OptSpec { long: "show", short: None, arg_kind: OptArgKind::Optional, val: 256 },
    OptSpec { long: "output-all", short: None, arg_kind: OptArgKind::None, val: 257 },
    OptSpec { long: "annotate", short: None, arg_kind: OptArgKind::Optional, val: 258 },
    OptSpec { long: "noheadings", short: None, arg_kind: OptArgKind::None, val: 259 },
    OptSpec { long: "raw", short: None, arg_kind: OptArgKind::None, val: 260 },
    OptSpec { long: "bytes", short: None, arg_kind: OptArgKind::None, val: 261 },
    OptSpec { long: "verbose", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'v' as i32 },
    OptSpec { long: "", short: Some(b'L'), arg_kind: OptArgKind::Required, val: b'L' as i32 },
    OptSpec { long: "", short: Some(b'U'), arg_kind: OptArgKind::Required, val: b'U' as i32 },
    OptSpec { long: "", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
    OptSpec { long: "", short: Some(b'V'), arg_kind: OptArgKind::None, val: b'V' as i32 },
];

const SWAP_FLAG_DISCARD: u32 = 0x10000;
const SWAP_FLAG_DISCARD_ONCE: u32 = 0x20000;
const SWAP_FLAG_DISCARD_PAGES: u32 = 0x40000;

fn emit_out(sys: &mut dyn Sys, prog: &[u8], data: &[u8]) -> i32 {
    match write_stdout_checked(sys, prog, data, 1) {
        Ok(()) => 0,
        Err(rc) => rc,
    }
}

fn format_help(prog: &[u8]) -> Vec<u8> {
    let p = String::from_utf8_lossy(prog);
    format!(
        "\nUsage:\n {p} [options] [<spec>]\n\nEnable devices and files for paging and swapping.\n\nOptions:\n -a, --all                enable all swaps from /etc/fstab\n -d, --discard[=<policy>] enable swap discards, if supported by device\n -e, --ifexists           silently skip devices that do not exist\n -f, --fixpgsz            reinitialize the swap space if necessary\n -o, --options <list>     comma-separated list of swap options\n -p, --priority <prio>    specify the priority of the swap device\n -s, --summary            display summary about used swap devices (DEPRECATED)\n -T, --fstab <path>       alternative file to /etc/fstab\n     --show[=<columns>]   display summary in definable table\n     --output-all         output all available columns\n     --annotate[=<when>]  annotate columns with a tooltip (always|never|auto)\n     --noheadings         don't print table heading (with --show)\n     --raw                use the raw output format (with --show)\n     --bytes              display swap size in bytes in --show output\n -v, --verbose            verbose mode\n\n -h, --help               display this help\n -V, --version            display version\n\nThe <spec> parameter:\n -L <label>             synonym for LABEL=<label>\n -U <uuid>              synonym for UUID=<uuid>\n LABEL=<label>          specifies device by swap area label\n UUID=<uuid>            specifies device by swap area UUID\n PARTLABEL=<label>      specifies device by partition label\n PARTUUID=<uuid>        specifies device by partition UUID\n <device>               name of device to be used\n <file>                 name of file to be used\n\nAvailable discard policy types (for --discard):\n once    : only single-time area discards are issued\n pages   : freed pages are discarded before they are reused\nIf no policy is selected, both discard types are enabled (default).\n\nAvailable output columns:\n NAME   device file or partition path\n TYPE   type of the device\n SIZE   size of the swap area\n USED   bytes in use\n PRIO   swap priority\n UUID   swap uuid\n LABEL  swap label\n\nFor more details see swapon(8).\n"
    )
    .into_bytes()
}

struct SwapRow {
    name: String,
    kind: String,
    size_kb: u64,
    used_kb: u64,
    prio: i32,
}

fn read_proc_swaps(sys: &dyn Sys) -> Vec<SwapRow> {
    let data = sys.read_file(b"/proc/swaps").unwrap_or_default();
    let mut rows = Vec::new();
    for (idx, line) in data.split(|&b| b == b'\n').enumerate() {
        if idx == 0 {
            continue;
        }
        let line = line.trim_ascii();
        if line.is_empty() {
            continue;
        }
        let cols: Vec<&[u8]> = line
            .split(|b| b.is_ascii_whitespace())
            .filter(|s| !s.is_empty())
            .collect();
        if cols.len() < 5 {
            continue;
        }
        let size_kb = core::str::from_utf8(cols[2]).ok().and_then(|s| s.parse().ok()).unwrap_or(0);
        let used_kb = core::str::from_utf8(cols[3]).ok().and_then(|s| s.parse().ok()).unwrap_or(0);
        let prio = core::str::from_utf8(cols[4]).ok().and_then(|s| s.parse().ok()).unwrap_or(-1);
        rows.push(SwapRow {
            name: String::from_utf8_lossy(cols[0]).into_owned(),
            kind: String::from_utf8_lossy(cols[1]).into_owned(),
            size_kb,
            used_kb,
            prio,
        });
    }
    rows
}

fn format_show_cell(row: &SwapRow, col: &str, bytes: bool) -> String {
    match col {
        "NAME" => row.name.clone(),
        "TYPE" => row.kind.clone(),
        "SIZE" => {
            let b = row.size_kb.saturating_mul(1024);
            if bytes {
                format!("{b}")
            } else {
                String::from_utf8_lossy(&ul_size_to_human(b, false, false, false)).into_owned()
            }
        }
        "USED" => {
            let b = row.used_kb.saturating_mul(1024);
            if bytes {
                format!("{b}")
            } else if b == 0 {
                String::from("0B")
            } else {
                String::from_utf8_lossy(&ul_size_to_human(b, false, false, false)).into_owned()
            }
        }
        "PRIO" => format!("{}", row.prio),
        _ => String::new(),
    }
}

fn resolve_swap_spec(sys: &dyn Sys, spec: &[u8]) -> Result<Vec<u8>, i32> {
    let (prefix_dir, val) = if let Some(v) = spec.strip_prefix(b"LABEL=") {
        (b"/dev/disk/by-label/".as_slice(), v)
    } else if let Some(v) = spec.strip_prefix(b"UUID=") {
        (b"/dev/disk/by-uuid/".as_slice(), v)
    } else if let Some(v) = spec.strip_prefix(b"PARTLABEL=") {
        (b"/dev/disk/by-partlabel/".as_slice(), v)
    } else if let Some(v) = spec.strip_prefix(b"PARTUUID=") {
        (b"/dev/disk/by-partuuid/".as_slice(), v)
    } else {
        return Ok(spec.to_vec());
    };
    if val.is_empty() || val.contains(&b'/') || val == b"." || val == b".." {
        return Err(2);
    }
    let mut path = prefix_dir.to_vec();
    path.extend_from_slice(val);
    if sys.stat(&path, true).is_ok() {
        Ok(path)
    } else {
        Err(2)
    }
}

fn parse_swap_opts(
    opts: &[u8],
    base_prio: Option<i32>,
    base_discard: u32,
) -> (Option<i32>, u32, bool, bool) {
    let mut prio = base_prio;
    let mut discard = base_discard;
    let mut noauto = false;
    let mut nofail = false;
    for tok in opts.split(|&b| b == b',') {
        match tok {
            b"noauto" => noauto = true,
            b"nofail" => nofail = true,
            b"discard" => {
                discard = SWAP_FLAG_DISCARD | SWAP_FLAG_DISCARD_ONCE | SWAP_FLAG_DISCARD_PAGES;
            }
            b"discard=once" => {
                discard = SWAP_FLAG_DISCARD | SWAP_FLAG_DISCARD_ONCE;
            }
            b"discard=pages" => {
                discard = SWAP_FLAG_DISCARD | SWAP_FLAG_DISCARD_PAGES;
            }
            other => {
                if let Some(p_raw) = other.strip_prefix(b"pri=") {
                    if let Ok(s) = core::str::from_utf8(p_raw) {
                        if let Ok(p) = s.parse::<i32>() {
                            if (-1..=32767).contains(&p) {
                                prio = Some(p);
                            }
                        }
                    }
                }
            }
        }
    }
    (prio, discard, noauto, nofail)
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

    let mut all = false;
    let mut summary = false;
    let mut show = false;
    let mut noheadings = false;
    let mut raw = false;
    let mut bytes = false;
    let mut discard = 0u32;
    let mut prio: Option<i32> = None;
    let mut show_cols: Vec<String> = alloc::vec![
        "NAME".into(),
        "TYPE".into(),
        "SIZE".into(),
        "USED".into(),
        "PRIO".into(),
    ];
    let mut specs: Vec<Vec<u8>> = Vec::new();
    let mut fstab_path: Vec<u8> = b"/etc/fstab".to_vec();
    let mut ifexists = false;
    let mut fixpgsz = false;
    let mut verbose = false;
    let mut cli_nofail = false;
    let mut cli_opts_raw: Vec<Vec<u8>> = Vec::new();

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
                97 => all = true,
                100 => match arg {
                    None => discard = SWAP_FLAG_DISCARD | SWAP_FLAG_DISCARD_ONCE | SWAP_FLAG_DISCARD_PAGES,
                    Some(b"once") => discard = SWAP_FLAG_DISCARD | SWAP_FLAG_DISCARD_ONCE,
                    Some(b"pages") => discard = SWAP_FLAG_DISCARD | SWAP_FLAG_DISCARD_PAGES,
                    Some(other) => {
                        let msg = format!(
                            "{}: unsupported discard policy: {}\n",
                            String::from_utf8_lossy(prog),
                            String::from_utf8_lossy(other)
                        );
                        let _ = emit_stderr(sys, msg.as_bytes());
                        return 1;
                    }
                },
                101 => ifexists = true,
                102 => fixpgsz = true,
                111 => {
                    if let Some(a) = arg {
                        cli_opts_raw.push(a.to_vec());
                    }
                }
                118 => verbose = true,
                258 => {}
                112 => {
                    match parse_ul_s32_or_err(prog, arg.unwrap_or(b""), b"failed to parse priority") {
                        Ok(p) if (-1..=32767).contains(&p) => prio = Some(p),
                        Ok(_) => {
                            let msg = format!("{}: priority out of range\n", String::from_utf8_lossy(prog));
                            let _ = emit_stderr(sys, msg.as_bytes());
                            return 1;
                        }
                        Err(e) => {
                            let _ = emit_stderr(sys, &e);
                            return 1;
                        }
                    }
                }
                115 => summary = true,
                84 => {
                    if let Some(a) = arg {
                        fstab_path = a.to_vec();
                    }
                }
                76 => {
                    let mut v = Vec::from(&b"LABEL="[..]);
                    v.extend_from_slice(arg.unwrap_or(b""));
                    specs.push(v);
                }
                85 => {
                    let mut v = Vec::from(&b"UUID="[..]);
                    v.extend_from_slice(arg.unwrap_or(b""));
                    specs.push(v);
                }
                256 => {
                    show = true;
                    if let Some(cols) = arg {
                        show_cols.clear();
                        for part in cols.split(|&b| b == b',') {
                            let up = String::from_utf8_lossy(part).to_ascii_uppercase();
                            if !matches!(up.as_str(), "NAME" | "TYPE" | "SIZE" | "USED" | "PRIO" | "UUID" | "LABEL") {
                                let msg = format!("{}: unknown column: {up}\n", String::from_utf8_lossy(prog));
                                let _ = emit_stderr(sys, msg.as_bytes());
                                return 1;
                            }
                            show_cols.push(up);
                        }
                    }
                }
                257 => {
                    show_cols = alloc::vec![
                        "NAME".into(),
                        "TYPE".into(),
                        "SIZE".into(),
                        "USED".into(),
                        "PRIO".into(),
                        "UUID".into(),
                        "LABEL".into(),
                    ];
                }
                259 => noheadings = true,
                260 => raw = true,
                261 => bytes = true,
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

    for op in parsed.operands {
        specs.push(op.to_vec());
    }

    if summary {
        let rows = read_proc_swaps(sys);
        if rows.is_empty() {
            return 0;
        }
        let data = sys.read_file(b"/proc/swaps").unwrap_or_default();
        return emit_out(sys, prog, &data);
    }

    if show || (!all && specs.is_empty()) {
        let rows = read_proc_swaps(sys);
        if rows.is_empty() {
            return 0;
        }
        let table: Vec<Vec<String>> = rows
            .iter()
            .map(|r| {
                show_cols
                    .iter()
                    .map(|c| format_show_cell(r, c, bytes))
                    .collect()
            })
            .collect();
        let mut out = String::new();
        if raw {
            if !noheadings {
                out.push_str(&show_cols.join(" "));
                out.push('\n');
            }
            for row in &table {
                out.push_str(&row.join(" "));
                out.push('\n');
            }
            return emit_out(sys, prog, out.as_bytes());
        }
        let widths: Vec<usize> = (0..show_cols.len())
            .map(|ci| {
                let wmax = table.iter().map(|r| r[ci].len()).max().unwrap_or(0);
                scols_column_width(wmax, show_cols[ci].len(), 0, noheadings)
            })
            .collect();
        if !noheadings {
            for (ci, h) in show_cols.iter().enumerate() {
                if ci > 0 {
                    out.push(' ');
                }
                let is_right = matches!(h.as_str(), "SIZE" | "USED" | "PRIO");
                if ci + 1 == show_cols.len() && !is_right {
                    out.push_str(h);
                } else if is_right {
                    out.push_str(&format!("{h:>width$}", width = widths[ci]));
                } else {
                    out.push_str(&format!("{h:<width$}", width = widths[ci]));
                }
            }
            out.push('\n');
        }
        for row in &table {
            for (ci, cell) in row.iter().enumerate() {
                if ci > 0 {
                    out.push(' ');
                }
                let is_right = matches!(show_cols[ci].as_str(), "SIZE" | "USED" | "PRIO");
                if ci + 1 == show_cols.len() && !is_right {
                    out.push_str(cell);
                } else if is_right {
                    out.push_str(&format!("{cell:>width$}", width = widths[ci]));
                } else {
                    out.push_str(&format!("{cell:<width$}", width = widths[ci]));
                }
            }
            out.push('\n');
        }
        return emit_out(sys, prog, out.as_bytes());
    }

    for opt_list in &cli_opts_raw {
        let (p2, d2, _, nf2) = parse_swap_opts(opt_list, prio, discard);
        prio = p2;
        discard = d2;
        if nf2 {
            cli_nofail = true;
        }
    }

    let cli_swap_flags = match prio {
        Some(p) if p >= 0 => swap_make_flags(p as u32, discard) as i32,
        _ => discard as i32,
    };

    if all && specs.is_empty() {
        let fstab = match sys.read_file(&fstab_path) {
            Ok(data) => data,
            Err(e) => {
                let msg = format_error(prog, Some(e), &fstab_path);
                let _ = emit_stderr(sys, &msg);
                return 1;
            }
        };
        let active_swaps = read_proc_swaps(sys);
        let entries = rustbox_core::util_linux::parse_fstab_entries(&fstab);
        let mut rc = 0;
        for ent in entries {
            if ent.fstype != b"swap" {
                continue;
            }
            let (ent_prio, ent_discard, ent_noauto, ent_nofail) =
                parse_swap_opts(&ent.options, None, 0);
            if ent_noauto {
                continue;
            }
            let eff_nofail = cli_nofail || ent_nofail;
            let eff_prio = prio.or(ent_prio);
            let eff_discard = if discard != 0 { discard } else { ent_discard };
            let eff_flags = match eff_prio {
                Some(p) if p >= 0 => swap_make_flags(p as u32, eff_discard) as i32,
                _ => eff_discard as i32,
            };
            let resolved = match resolve_swap_spec(sys, &ent.spec) {
                Ok(p) => p,
                Err(e) => {
                    if ifexists || eff_nofail {
                        continue;
                    }
                    let msg = format_error(prog, Some(e), &ent.spec);
                    let _ = emit_stderr(sys, &msg);
                    rc = 1;
                    continue;
                }
            };
            if active_swaps.iter().any(|r| r.name.as_bytes() == resolved.as_slice()) {
                continue;
            }
            if ifexists && sys.stat(&resolved, true).is_err() {
                continue;
            }
            if fixpgsz {
                if let Err(e) =
                    crate::mkswap::reinit_swap_header_if_pagesize_mismatch(sys, prog, &resolved, verbose)
                {
                    let msg = format_error(prog, Some(e), &resolved);
                    let _ = emit_stderr(sys, &msg);
                    rc = 1;
                    continue;
                }
            }
            if let Err(e) = sys.swapon_path(&resolved, eff_flags) {
                if eff_nofail && matches!(e, 2 | 6 | 19) {
                    continue;
                }
                let msg = format_error(prog, Some(e), &resolved);
                let _ = emit_stderr(sys, &msg);
                rc = 1;
            }
        }
        return rc;
    }

    let mut rc = 0;
    for raw_spec in specs {
        let dev = match resolve_swap_spec(sys, &raw_spec) {
            Ok(p) => p,
            Err(e) => {
                if ifexists || cli_nofail {
                    continue;
                }
                let msg = format_error(prog, Some(e), &raw_spec);
                let _ = emit_stderr(sys, &msg);
                rc = 1;
                continue;
            }
        };
        if ifexists && sys.stat(&dev, true).is_err() {
            continue;
        }
        if fixpgsz {
            if let Err(e) =
                crate::mkswap::reinit_swap_header_if_pagesize_mismatch(sys, prog, &dev, verbose)
            {
                let msg = format_error(prog, Some(e), &dev);
                let _ = emit_stderr(sys, &msg);
                rc = 1;
                continue;
            }
        }
        if let Err(e) = sys.swapon_path(&dev, cli_swap_flags) {
            if cli_nofail && matches!(e, 2 | 6 | 19) {
                continue;
            }
            let msg = format_error(prog, Some(e), &dev);
            let _ = emit_stderr(sys, &msg);
            rc = 1;
        }
    }
    rc
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustbox_sys::mock::MockSys;

    #[test]
    fn swapon_fixpgsz_reinitializes_mismatched_pagesize_preserving_metadata() {
        let mut sys = MockSys::default();
        sys.files.insert(b"/tmp/swap.img".to_vec(), alloc::vec![0u8; 512 * 1024]);
        let uuid_s = b"11223344-5566-4777-8888-99aabbccddee";
        assert_eq!(
            crate::mkswap::run(
                b"mkswap",
                &[b"-p", b"16384", b"-L", b"rbswap", b"-U", uuid_s, b"/tmp/swap.img"],
                &mut sys,
            ),
            0
        );
        let before = sys.files.get(b"/tmp/swap.img".as_slice()).unwrap().clone();
        assert_eq!(&before[16384 - 10..16384], b"SWAPSPACE2");
        assert_ne!(&before[4096 - 10..4096], b"SWAPSPACE2");

        assert_eq!(run(b"swapon", &[b"--fixpgsz", b"/tmp/swap.img"], &mut sys), 0);
        let after = sys.files.get(b"/tmp/swap.img".as_slice()).unwrap();
        assert_eq!(&after[4096 - 10..4096], b"SWAPSPACE2");
        assert_ne!(&after[16384 - 10..16384], b"SWAPSPACE2");
        assert_eq!(&after[1024 + 28..1024 + 34], b"rbswap");
        assert_eq!(&after[1024 + 12..1024 + 28], &before[1024 + 12..1024 + 28]);

        // Non-swap file must NOT be clobbered by --fixpgsz
        let sentinel = alloc::vec![0x5a; 64 * 1024];
        sys.files.insert(b"/tmp/data.bin".to_vec(), sentinel.clone());
        assert_eq!(run(b"swapon", &[b"--fixpgsz", b"/tmp/data.bin"], &mut sys), 0);
        assert_eq!(sys.files.get(b"/tmp/data.bin".as_slice()).unwrap(), &sentinel);
    }
}
