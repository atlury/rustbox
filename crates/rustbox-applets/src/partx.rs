// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::blkid_probe::{PartEntry, probe_partition_table};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    format_ul_exclusive_err, format_ul_try_help, format_ul_version, format_ul_warn,
    format_ul_warnx, parse_ul_u64_or_err, scols_escape_pairs_bytes, ul_size_to_human,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const BLKPG_ADD_PARTITION: i32 = 1;
const BLKPG_DEL_PARTITION: i32 = 2;
const BLKPG_RESIZE_PARTITION: i32 = 3;

const PT_TYPES: &[u8] = b"aix\nsgi\nsun\ndos\ngpt\nPMBR\nmac\nultrix\nbsd\nunixware\nsolaris\nminix\natari\n";

#[derive(Clone, Copy, PartialEq, Eq)]
enum PartxAct {
    None,
    Add,
    Delete,
    Update,
    Show,
    List,
}

fn usage(program_name: &[u8]) -> Vec<u8> {
    let prog = core::str::from_utf8(rustbox_core::diag::short_program_name(program_name))
        .unwrap_or("partx");
    format!(
        concat!(
            "\nUsage:\n",
            " {prog} [-a|-d|-s|-u] [--nr <n:m> | <partition>] <disk>\n\n",
            "Tell the kernel about the presence and numbering of partitions.\n\n",
            "Options:\n",
            " -a, --add            add specified partitions or all of them\n",
            " -d, --delete         delete specified partitions or all of them\n",
            " -u, --update         update specified partitions or all of them\n",
            " -s, --show           list partitions\n\n",
            " -b, --bytes          print SIZE in bytes rather than in human readable format\n",
            " -g, --noheadings     don't print headings for --show\n",
            " -n, --nr <n:m>       specify the range of partitions (e.g. --nr 2:4)\n",
            " -o, --output <list>  define which output columns to use\n",
            "     --output-all     output all columns\n",
            " -P, --pairs          use key=\"value\" output format\n",
            " -r, --raw            use raw output format\n",
            " -S, --sector-size <num>  overwrite sector size\n",
            " -t, --type <type>    specify the partition type\n",
            "     --list-types     list supported partition types and exit\n",
            " -v, --verbose        verbose mode\n\n",
            " -h, --help           display this help\n",
            " -V, --version        display version\n\n",
            "Available output columns:\n",
            "         NR  partition number\n",
            "      START  start of the partition in sectors\n",
            "        END  end of the partition in sectors\n",
            "    SECTORS  number of sectors\n",
            "       SIZE  human readable size\n",
            "       NAME  partition name\n",
            "       UUID  partition UUID\n",
            "       TYPE  partition type (a string, a UUID, or hex)\n",
            "      FLAGS  partition flags\n",
            "     SCHEME  partition table type (dos, gpt, ...)\n\n",
            "For more details see partx(8).\n"
        ),
        prog = prog
    )
    .into_bytes()
}

fn parse_range(arg: &[u8]) -> Option<(i32, i32)> {
    let text = core::str::from_utf8(arg).ok()?;
    let (a, b) = if let Some(pos) = text.find(':') {
        (&text[..pos], &text[pos + 1..])
    } else if let Some(pos) = text.find('-') {
        (&text[..pos], &text[pos + 1..])
    } else {
        (text, text)
    };
    let lo = if a.is_empty() { 0 } else { a.parse::<i32>().ok()? };
    let hi = if b.is_empty() { 0 } else { b.parse::<i32>().ok()? };
    Some((lo, hi))
}

fn in_range(nr: u32, lower: i32, upper: i32) -> bool {
    let n = nr as i32;
    if lower > 0 && n < lower {
        return false;
    }
    if upper > 0 && n > upper {
        return false;
    }
    true
}

fn is_right_col(col: &[u8]) -> bool {
    matches!(
        col,
        b"NR" | b"START" | b"END" | b"SECTORS" | b"SIZE" | b"TYPE"
    )
}

fn col_value(p: &PartEntry, scheme: &[u8], ssz: u64, bytes_mode: bool, col: &[u8]) -> Vec<u8> {
    match col {
        b"NR" => format!("{}", p.nr).into_bytes(),
        b"START" => format!("{}", p.start_sec).into_bytes(),
        b"END" => format!("{}", p.start_sec + p.nr_sectors.saturating_sub(1)).into_bytes(),
        b"SECTORS" => format!("{}", p.nr_sectors).into_bytes(),
        b"SIZE" => {
            let b = p.nr_sectors.saturating_mul(ssz);
            if bytes_mode {
                format!("{b}").into_bytes()
            } else {
                ul_size_to_human(b, false, false, false)
            }
        }
        b"NAME" => p.name.clone(),
        b"UUID" => p.uuid.clone(),
        b"TYPE" => p.part_type.clone(),
        b"FLAGS" => p.flags.clone(),
        b"SCHEME" => scheme.to_vec(),
        _ => Vec::new(),
    }
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    const OPT_LIST_TYPES: i32 = 256;
    const OPT_OUTPUT_ALL: i32 = 257;

    let specs = [
        OptSpec { long: "add", short: Some(b'a'), arg_kind: OptArgKind::None, val: b'a' as i32 },
        OptSpec { long: "bytes", short: Some(b'b'), arg_kind: OptArgKind::None, val: b'b' as i32 },
        OptSpec { long: "delete", short: Some(b'd'), arg_kind: OptArgKind::None, val: b'd' as i32 },
        OptSpec { long: "noheadings", short: Some(b'g'), arg_kind: OptArgKind::None, val: b'g' as i32 },
        OptSpec { long: "list", short: Some(b'l'), arg_kind: OptArgKind::None, val: b'l' as i32 },
        OptSpec { long: "nr", short: Some(b'n'), arg_kind: OptArgKind::Required, val: b'n' as i32 },
        OptSpec { long: "output", short: Some(b'o'), arg_kind: OptArgKind::Required, val: b'o' as i32 },
        OptSpec { long: "output-all", short: None, arg_kind: OptArgKind::None, val: OPT_OUTPUT_ALL },
        OptSpec { long: "pairs", short: Some(b'P'), arg_kind: OptArgKind::None, val: b'P' as i32 },
        OptSpec { long: "raw", short: Some(b'r'), arg_kind: OptArgKind::None, val: b'r' as i32 },
        OptSpec { long: "show", short: Some(b's'), arg_kind: OptArgKind::None, val: b's' as i32 },
        OptSpec { long: "sector-size", short: Some(b'S'), arg_kind: OptArgKind::Required, val: b'S' as i32 },
        OptSpec { long: "type", short: Some(b't'), arg_kind: OptArgKind::Required, val: b't' as i32 },
        OptSpec { long: "list-types", short: None, arg_kind: OptArgKind::None, val: OPT_LIST_TYPES },
        OptSpec { long: "update", short: Some(b'u'), arg_kind: OptArgKind::None, val: b'u' as i32 },
        OptSpec { long: "verbose", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'v' as i32 },
        OptSpec { long: "help", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
        OptSpec { long: "version", short: Some(b'V'), arg_kind: OptArgKind::None, val: b'V' as i32 },
    ];

    let parsed = match parse_getopt_long(
        program_name,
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

    let mut act = PartxAct::None;
    let mut act_name: &[u8] = b"";
    let mut bytes_mode = false;
    let mut noheadings = false;
    let mut pairs = false;
    let mut raw = false;
    let mut lower = 0i32;
    let mut upper = 0i32;
    let mut sector_size = 0u64;
    let mut type_filter: Option<Vec<u8>> = None;
    let mut cols: Vec<Vec<u8>> = Vec::new();

    for ev in &parsed.events {
        match ev {
            OptEvent::Help => {
                let msg = usage(program_name);
                return if write_stdout_checked(sys, program_name, &msg, 1).is_ok() { 0 } else { 1 };
            }
            OptEvent::Version => {
                let v = format_ul_version(program_name);
                return if write_stdout_checked(sys, program_name, &v, 1).is_ok() { 0 } else { 1 };
            }
            OptEvent::Option { val, arg } => {
                let v = *val;
                if v == b'h' as i32 {
                    let msg = usage(program_name);
                    return if write_stdout_checked(sys, program_name, &msg, 1).is_ok() { 0 } else { 1 };
                } else if v == b'V' as i32 {
                    let vmsg = format_ul_version(program_name);
                    return if write_stdout_checked(sys, program_name, &vmsg, 1).is_ok() { 0 } else { 1 };
                } else if v == OPT_LIST_TYPES {
                    return if write_stdout_checked(sys, program_name, PT_TYPES, 1).is_ok() { 0 } else { 1 };
                } else if v == b'a' as i32 || v == b'd' as i32 || v == b'u' as i32 || v == b's' as i32 || v == b'l' as i32 || v == b'P' as i32 || v == b'r' as i32 {
                    let (new_act, new_name) = match v {
                        x if x == b'a' as i32 => (PartxAct::Add, b"add".as_slice()),
                        x if x == b'd' as i32 => (PartxAct::Delete, b"delete".as_slice()),
                        x if x == b'u' as i32 => (PartxAct::Update, b"update".as_slice()),
                        x if x == b'l' as i32 => (PartxAct::List, b"list".as_slice()),
                        x if x == b'P' as i32 => {
                            pairs = true;
                            (PartxAct::Show, b"pairs".as_slice())
                        }
                        x if x == b'r' as i32 => {
                            raw = true;
                            (PartxAct::Show, b"raw".as_slice())
                        }
                        _ => (PartxAct::Show, b"show".as_slice()),
                    };
                    if act != PartxAct::None && !act_name.is_empty() && new_name != act_name {
                        emit_stderr(sys, &format_ul_exclusive_err(program_name, act_name, new_name));
                        return 1;
                    }
                    act = new_act;
                    act_name = new_name;
                } else if v == b'b' as i32 {
                    bytes_mode = true;
                } else if v == b'g' as i32 {
                    noheadings = true;
                } else if v == b'n' as i32 {
                    match parse_range(arg.as_deref().unwrap_or(b"")) {
                        Some((l, u)) => {
                            lower = l;
                            upper = u;
                        }
                        None => {
                            emit_stderr(sys, &format_ul_warnx(program_name, b"failed to parse --nr <M-N> range"));
                            return 1;
                        }
                    }
                } else if v == b'S' as i32 {
                    match parse_ul_u64_or_err(program_name, arg.as_deref().unwrap_or(b""), b"invalid sector size argument") {
                        Ok(s) => sector_size = s,
                        Err(m) => {
                            emit_stderr(sys, &m);
                            return 1;
                        }
                    }
                } else if v == b't' as i32 {
                    type_filter = arg.map(|a| a.to_vec());
                } else if v == b'o' as i32 {
                    for p in arg.as_deref().unwrap_or(b"").split(|&b| b == b',') {
                        if !p.is_empty() {
                            cols.push(p.to_vec());
                        }
                    }
                } else if v == OPT_OUTPUT_ALL {
                    cols = [b"NR".as_slice(), b"START", b"END", b"SECTORS", b"SIZE", b"NAME", b"UUID", b"TYPE", b"FLAGS", b"SCHEME"]
                        .iter()
                        .map(|c| c.to_vec())
                        .collect();
                }
            }
        }
    }

    if act == PartxAct::None {
        act = PartxAct::Show;
    }

    let wholedisk: Vec<u8> = if parsed.operands.len() == 2 {
        parsed.operands[1].to_vec()
    } else if parsed.operands.len() == 1 {
        let dev = &parsed.operands[0];
        if let Err(e) = sys.stat(dev, true) {
            let mut msg = b"stat of ".to_vec();
            msg.extend_from_slice(dev);
            msg.extend_from_slice(b" failed");
            emit_stderr(sys, &format_ul_warn(program_name, &msg, e));
            return 1;
        }
        dev.to_vec()
    } else {
        let mut msg = format_ul_warnx(program_name, b"bad usage");
        msg.extend_from_slice(&format_ul_try_help(program_name));
        emit_stderr(sys, &msg);
        return 1;
    };

    if act == PartxAct::Add || act == PartxAct::Delete {
        match sys.stat(&wholedisk, true) {
            Ok(st) if (st.mode & 0o170000) != 0o060000 => {
                if act == PartxAct::Delete {
                    let mut msg = wholedisk.clone();
                    msg.extend_from_slice(b": cannot delete partitions");
                    emit_stderr(sys, &format_ul_warnx(program_name, &msg));
                    return 1;
                }
            }
            Err(_) => {
                emit_stderr(sys, &format_ul_warnx(program_name, &wholedisk));
                return 1;
            }
            _ => {}
        }
    }

    let fd = match sys.open_ro_flags(&wholedisk, false) {
        Ok(fd) => fd,
        Err(e) => {
            let mut msg = b"cannot open ".to_vec();
            msg.extend_from_slice(&wholedisk);
            emit_stderr(sys, &format_ul_warn(program_name, &msg, e));
            return 1;
        }
    };

    if act == PartxAct::Delete {
        let lo = if lower > 0 { lower } else { 1 };
        let hi = if upper > 0 { upper } else { 128 };
        let mut rc = 0;
        for pno in lo..=hi {
            if let Err(e) = sys.blkpg_part(fd, BLKPG_DEL_PARTITION, pno, 0, 0) {
                if e != 6 {
                    let msg = format!("partition #{pno} removal failed");
                    emit_stderr(sys, &format_ul_warn(program_name, msg.as_bytes(), e));
                    rc = 1;
                }
            }
        }
        let _ = sys.close_fd(fd);
        return rc;
    }

    let dev_size = match sys.fstat_fd(fd) {
        Ok(st) => {
            if (st.mode & 0o170000) == 0o060000 {
                sys.blkdev_get_size_bytes(fd).unwrap_or(0)
            } else {
                st.size.max(0) as u64
            }
        }
        Err(_) => 0,
    };

    let ssz = if sector_size > 0 { sector_size } else { 512 };
    let table = probe_partition_table(dev_size, ssz, &[], type_filter.as_deref(), |off, buf| {
        if sys.lseek_set(fd, off as i64).is_err() {
            return 0;
        }
        let mut got = 0usize;
        while got < buf.len() {
            match sys.read_fd(fd, &mut buf[got..]) {
                Ok(0) => break,
                Ok(n) => got += n,
                Err(_) => break,
            }
        }
        got
    });

    let Some(pt) = table else {
        let _ = sys.close_fd(fd);
        let mut msg = wholedisk;
        msg.extend_from_slice(b": failed to read partition table");
        emit_stderr(sys, &format_ul_warnx(program_name, &msg));
        return 1;
    };

    let mut rc = 0;
    match act {
        PartxAct::Add => {
            for p in &pt.parts {
                if !in_range(p.nr, lower, upper) {
                    continue;
                }
                let st_b = p.start_sec.saturating_mul(ssz) as i64;
                let len_b = p.nr_sectors.saturating_mul(ssz) as i64;
                if let Err(e) = sys.blkpg_part(fd, BLKPG_ADD_PARTITION, p.nr as i32, st_b, len_b) {
                    let msg = format!("error adding partition {}", p.nr);
                    emit_stderr(sys, &format_ul_warn(program_name, msg.as_bytes(), e));
                    rc = 1;
                }
            }
        }
        PartxAct::Update => {
            for p in &pt.parts {
                if !in_range(p.nr, lower, upper) {
                    continue;
                }
                let st_b = p.start_sec.saturating_mul(ssz) as i64;
                let len_b = p.nr_sectors.saturating_mul(ssz) as i64;
                if let Err(e) = sys.blkpg_part(fd, BLKPG_RESIZE_PARTITION, p.nr as i32, st_b, len_b) {
                    let msg = format!("error updating partition {}", p.nr);
                    emit_stderr(sys, &format_ul_warn(program_name, msg.as_bytes(), e));
                    rc = 1;
                }
            }
        }
        PartxAct::List => {
            let mut out = Vec::new();
            for p in &pt.parts {
                if !in_range(p.nr, lower, upper) {
                    continue;
                }
                let line = format!(
                    "#{}: {:>9}-{:>9} ({:>9} sectors, {:>7} MB)\n",
                    p.nr,
                    p.start_sec,
                    p.start_sec + p.nr_sectors.saturating_sub(1),
                    p.nr_sectors,
                    p.nr_sectors.saturating_mul(ssz) / 1_000_000
                );
                out.extend_from_slice(line.as_bytes());
            }
            if write_stdout_checked(sys, program_name, &out, 1).is_err() {
                rc = 1;
            }
        }
        PartxAct::Show | PartxAct::None => {
            if cols.is_empty() {
                cols = [b"NR".as_slice(), b"START", b"END", b"SECTORS", b"SIZE", b"NAME", b"UUID"]
                    .iter()
                    .map(|c| c.to_vec())
                    .collect();
            }
            let selected: Vec<&PartEntry> = pt
                .parts
                .iter()
                .filter(|p| in_range(p.nr, lower, upper))
                .collect();
            if !selected.is_empty() {
                let mut out = Vec::new();
                if pairs {
                    for p in selected {
                        for (idx, c) in cols.iter().enumerate() {
                            if idx > 0 {
                                out.push(b' ');
                            }
                            out.extend_from_slice(c);
                            out.extend_from_slice(b"=\"");
                            let val = col_value(p, pt.scheme, ssz, bytes_mode, c);
                            out.extend_from_slice(&scols_escape_pairs_bytes(&val));
                            out.push(b'"');
                        }
                        out.push(b'\n');
                    }
                } else if raw {
                    if !noheadings {
                        for (idx, c) in cols.iter().enumerate() {
                            if idx > 0 {
                                out.push(b' ');
                            }
                            out.extend_from_slice(c);
                        }
                        out.push(b'\n');
                    }
                    for p in selected {
                        for (idx, c) in cols.iter().enumerate() {
                            if idx > 0 {
                                out.push(b' ');
                            }
                            let val = col_value(p, pt.scheme, ssz, bytes_mode, c);
                            if !val.is_empty() {
                                out.extend_from_slice(&val);
                            }
                        }
                        out.push(b'\n');
                    }
                } else {
                    let rows: Vec<Vec<Vec<u8>>> = selected
                        .iter()
                        .map(|p| cols.iter().map(|c| col_value(p, pt.scheme, ssz, bytes_mode, c)).collect())
                        .collect();
                    let widths: Vec<usize> = (0..cols.len())
                        .map(|ci| {
                            let hlen = if noheadings { 0 } else { cols[ci].len() };
                            let rmax = rows
                                .iter()
                                .map(|r| core::str::from_utf8(&r[ci]).map(|s| s.chars().count()).unwrap_or(r[ci].len()))
                                .max()
                                .unwrap_or(0);
                            hlen.max(rmax)
                        })
                        .collect();
                    if !noheadings {
                        for (ci, c) in cols.iter().enumerate() {
                            if ci > 0 {
                                out.push(b' ');
                            }
                            let right = is_right_col(c);
                            let pad = widths[ci].saturating_sub(c.len());
                            if right {
                                for _ in 0..pad {
                                    out.push(b' ');
                                }
                                out.extend_from_slice(c);
                            } else if ci + 1 == cols.len() {
                                out.extend_from_slice(c);
                            } else {
                                out.extend_from_slice(c);
                                for _ in 0..pad {
                                    out.push(b' ');
                                }
                            }
                        }
                        out.push(b'\n');
                    }
                    for row in &rows {
                        for (ci, val) in row.iter().enumerate() {
                            if ci > 0 {
                                out.push(b' ');
                            }
                            let right = is_right_col(&cols[ci]);
                            let vlen = core::str::from_utf8(val).map(|s| s.chars().count()).unwrap_or(val.len());
                            let pad = widths[ci].saturating_sub(vlen);
                            if ci + 1 == cols.len() && (!right || val.is_empty()) {
                                out.extend_from_slice(val);
                            } else if right {
                                for _ in 0..pad {
                                    out.push(b' ');
                                }
                                out.extend_from_slice(val);
                            } else {
                                out.extend_from_slice(val);
                                for _ in 0..pad {
                                    out.push(b' ');
                                }
                            }
                        }
                        out.push(b'\n');
                    }
                }
                if write_stdout_checked(sys, program_name, &out, 1).is_err() {
                    rc = 1;
                }
            }
        }
        PartxAct::Delete => {}
    }

    let _ = sys.close_fd(fd);
    rc
}
