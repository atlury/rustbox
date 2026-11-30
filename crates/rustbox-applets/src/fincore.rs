// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    format_ul_version, format_ul_warn, format_ul_warnx, mode_file_type, scols_column_width,
    ul_size_to_human,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const OPT_OUTPUT_ALL: i32 = 128;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Col {
    Pages = 0,
    Size = 1,
    File = 2,
    Res = 3,
    DirtyPages = 4,
    Dirty = 5,
    WritebackPages = 6,
    Writeback = 7,
    EvictedPages = 8,
    Evicted = 9,
    RecentlyEvictedPages = 10,
    RecentlyEvicted = 11,
}

const ALL_COLS: [Col; 12] = [
    Col::Pages,
    Col::Size,
    Col::File,
    Col::Res,
    Col::DirtyPages,
    Col::Dirty,
    Col::WritebackPages,
    Col::Writeback,
    Col::EvictedPages,
    Col::Evicted,
    Col::RecentlyEvictedPages,
    Col::RecentlyEvicted,
];

impl Col {
    fn name(self) -> &'static str {
        match self {
            Col::Pages => "PAGES",
            Col::Size => "SIZE",
            Col::File => "FILE",
            Col::Res => "RES",
            Col::DirtyPages => "DIRTY_PAGES",
            Col::Dirty => "DIRTY",
            Col::WritebackPages => "WRITEBACK_PAGES",
            Col::Writeback => "WRITEBACK",
            Col::EvictedPages => "EVICTED_PAGES",
            Col::Evicted => "EVICTED",
            Col::RecentlyEvictedPages => "RECENTLY_EVICTED_PAGES",
            Col::RecentlyEvicted => "RECENTLY_EVICTED",
        }
    }

    fn whint(self) -> usize {
        match self {
            Col::File => 4,
            Col::Size | Col::Res | Col::Dirty | Col::Writeback | Col::Evicted | Col::RecentlyEvicted => 5,
            _ => 1,
        }
    }

    fn is_right(self) -> bool {
        self != Col::File
    }

    fn is_pages(self) -> bool {
        matches!(
            self,
            Col::Pages
                | Col::DirtyPages
                | Col::WritebackPages
                | Col::EvictedPages
                | Col::RecentlyEvictedPages
        )
    }

    fn from_name(n: &[u8]) -> Option<Self> {
        ALL_COLS
            .iter()
            .copied()
            .find(|c| c.name().as_bytes().eq_ignore_ascii_case(n))
    }
}

const SPECS: [OptSpec<'static>; 11] = [
    OptSpec {
        long: "bytes",
        short: Some(b'b'),
        arg_kind: OptArgKind::None,
        val: b'b' as i32,
    },
    OptSpec {
        long: "total",
        short: Some(b'c'),
        arg_kind: OptArgKind::None,
        val: b'c' as i32,
    },
    OptSpec {
        long: "noheadings",
        short: Some(b'n'),
        arg_kind: OptArgKind::None,
        val: b'n' as i32,
    },
    OptSpec {
        long: "output",
        short: Some(b'o'),
        arg_kind: OptArgKind::Required,
        val: b'o' as i32,
    },
    OptSpec {
        long: "output-all",
        short: None,
        arg_kind: OptArgKind::None,
        val: OPT_OUTPUT_ALL,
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
    OptSpec {
        long: "json",
        short: Some(b'J'),
        arg_kind: OptArgKind::None,
        val: b'J' as i32,
    },
    OptSpec {
        long: "raw",
        short: Some(b'r'),
        arg_kind: OptArgKind::None,
        val: b'r' as i32,
    },
    OptSpec {
        long: "recursive",
        short: Some(b'R'),
        arg_kind: OptArgKind::None,
        val: b'R' as i32,
    },
    OptSpec {
        long: "cachestat",
        short: Some(b'C'),
        arg_kind: OptArgKind::None,
        val: b'C' as i32,
    },
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let short = short_program_name(program_name);
    let mut out = Vec::new();
    out.extend_from_slice(b"\nUsage:\n ");
    out.extend_from_slice(short);
    out.extend_from_slice(
        b" [options] file...\n\nOptions:\n -J, --json            use JSON output format\n -b, --bytes           print sizes in bytes rather than in human readable format\n -c, --total           produce a grand total\n -n, --noheadings      don't print headings\n -o, --output <list>   output columns\n     --output-all      output all columns\n -r, --raw             use raw output format\n -R, --recursive       recursively check all files in directories\n -C, --cachestat       force usage of cachestat syscall\n\n -h, --help            display this help\n -V, --version         display version\n\nAvailable output columns:\n                  PAGES  file data resident in memory in pages\n                   SIZE  size of the file\n                   FILE  file name\n                    RES  file data resident in memory in bytes\n            DIRTY_PAGES  number of dirty pages\n                  DIRTY  number of dirty bytes\n        WRITEBACK_PAGES  number of pages marked for writeback\n              WRITEBACK  number of bytes marked for writeback\n          EVICTED_PAGES  number of evicted pages\n                EVICTED  number of evicted bytes\n RECENTLY_EVICTED_PAGES  number of recently evicted pages\n       RECENTLY_EVICTED  number of recently evicted bytes\n\nFor more details see fincore(1).\n",
    );
    out
}

#[derive(Default, Clone)]
struct FileRowState {
    name: Vec<u8>,
    file_size: u64,
    nr_cache: u64,
    nr_dirty: u64,
    nr_writeback: u64,
    nr_evicted: u64,
    nr_recently_evicted: u64,
    has_cstat: bool,
}

fn collect_recursive(path: &[u8], sys: &dyn Sys, out: &mut Vec<Vec<u8>>) {
    let Ok(entries) = sys.read_dir(path) else {
        return;
    };
    let mut names: Vec<Vec<u8>> = entries.into_iter().map(|(n, _)| n).collect();
    names.sort();
    for name in names {
        if name == b"." || name == b".." {
            continue;
        }
        let mut child = path.to_vec();
        if !child.ends_with(b"/") {
            child.push(b'/');
        }
        child.extend_from_slice(&name);
        match sys.stat(&child, false) {
            Ok(st) if mode_file_type(st.mode) == 0o040000 => collect_recursive(&child, sys, out),
            Ok(st) if matches!(mode_file_type(st.mode), 0o100000 | 0o060000) => out.push(child),
            _ => {}
        }
    }
}

fn push_json_escaped(out: &mut Vec<u8>, s: &[u8]) {
    out.push(b'"');
    for &b in s {
        match b {
            b'"' => out.extend_from_slice(b"\\\""),
            b'\\' => out.extend_from_slice(b"\\\\"),
            0x08 => out.extend_from_slice(b"\\b"),
            0x0c => out.extend_from_slice(b"\\f"),
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\r' => out.extend_from_slice(b"\\r"),
            b'\t' => out.extend_from_slice(b"\\t"),
            0..=0x1f => {
                out.extend_from_slice(format!("\\u{b:04x}").as_bytes());
            }
            _ => out.push(b),
        }
    }
    out.push(b'"');
}

fn cell_text(col: Col, st: &FileRowState, pagesize: usize, bytes: bool) -> Option<Vec<u8>> {
    match col {
        Col::File => Some(st.name.clone()),
        Col::Size => {
            if bytes {
                Some(format!("{}", st.file_size).into_bytes())
            } else {
                Some(ul_size_to_human(st.file_size, false, false, false))
            }
        }
        Col::Pages => Some(format!("{}", st.nr_cache).into_bytes()),
        Col::Res => {
            let v = st.nr_cache.saturating_mul(pagesize as u64);
            if bytes {
                Some(format!("{v}").into_bytes())
            } else {
                Some(ul_size_to_human(v, false, false, false))
            }
        }
        Col::DirtyPages | Col::Dirty | Col::WritebackPages | Col::Writeback | Col::EvictedPages | Col::Evicted | Col::RecentlyEvictedPages | Col::RecentlyEvicted => {
            if !st.has_cstat {
                return None;
            }
            let pages = match col {
                Col::DirtyPages | Col::Dirty => st.nr_dirty,
                Col::WritebackPages | Col::Writeback => st.nr_writeback,
                Col::EvictedPages | Col::Evicted => st.nr_evicted,
                _ => st.nr_recently_evicted,
            };
            if col.is_pages() {
                Some(format!("{pages}").into_bytes())
            } else {
                let v = pages.saturating_mul(pagesize as u64);
                if bytes {
                    Some(format!("{v}").into_bytes())
                } else {
                    Some(ul_size_to_human(v, false, false, false))
                }
            }
        }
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

    let mut bytes = false;
    let mut show_total = false;
    let mut noheadings = false;
    let mut outarg: Option<&[u8]> = None;
    let mut columns: Vec<Col> = Vec::new();
    let mut json = false;
    let mut raw = false;
    let mut recursive = false;
    let pagesize = sys.page_size().max(1);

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
                x if x == b'b' as i32 => bytes = true,
                x if x == b'c' as i32 => show_total = true,
                x if x == b'C' as i32 => {
                    emit_stderr(
                        sys,
                        &format_ul_warnx(program_name, b"cachestat option is not supported"),
                    );
                    return 1;
                }
                x if x == b'n' as i32 => noheadings = true,
                x if x == b'o' as i32 => outarg = arg,
                x if x == OPT_OUTPUT_ALL => {
                    columns = ALL_COLS.to_vec();
                }
                x if x == b'J' as i32 => json = true,
                x if x == b'r' as i32 => raw = true,
                x if x == b'R' as i32 => recursive = true,
                _ => return 1,
            },
        }
    }

    if parsed.operands.is_empty() {
        emit_stderr(sys, &format_ul_warnx(program_name, b"no file specified"));
        emit_stderr(
            sys,
            &rustbox_core::util_linux::format_ul_try_help(program_name),
        );
        return 1;
    }

    if columns.is_empty() {
        columns.extend_from_slice(&[Col::Res, Col::Pages, Col::Size, Col::File]);
    }
    if let Some(list) = outarg {
        let append = list.starts_with(b"+");
        let spec = if append { &list[1..] } else { list };
        if !append {
            columns.clear();
        }
        for tok in spec.split(|&b| b == b',') {
            let Some(col) = Col::from_name(tok) else {
                let msg = format!("unknown column: {}", String::from_utf8_lossy(tok));
                emit_stderr(sys, &format_ul_warnx(program_name, msg.as_bytes()));
                return 1;
            };
            columns.push(col);
        }
    }

    let mut targets: Vec<Vec<u8>> = Vec::new();
    if recursive {
        for &op in &parsed.operands {
            match sys.stat(op, false) {
                Ok(st) if mode_file_type(st.mode) == 0o040000 => {
                    collect_recursive(op, sys, &mut targets)
                }
                Ok(st) if matches!(mode_file_type(st.mode), 0o100000 | 0o060000) => {
                    targets.push(op.to_vec())
                }
                Ok(_) => {}
                Err(errno) => {
                    let msg = format!("failed to open: {}", String::from_utf8_lossy(op));
                    emit_stderr(sys, &format_ul_warn(program_name, msg.as_bytes(), errno));
                }
            }
        }
    } else {
        for &op in &parsed.operands {
            targets.push(op.to_vec());
        }
    }

    let mut rows: Vec<FileRowState> = Vec::new();
    let mut totals = FileRowState {
        name: b"TOTAL".to_vec(),
        ..Default::default()
    };
    let mut rc = 0i32;

    for target in targets {
        let fd = match sys.open_ro_flags(&target, false) {
            Ok(fd) => fd,
            Err(errno) => {
                let msg = format!("failed to open: {}", String::from_utf8_lossy(&target));
                emit_stderr(sys, &format_ul_warn(program_name, msg.as_bytes(), errno));
                rc = 1;
                continue;
            }
        };
        let st = match sys.fstat_fd(fd) {
            Ok(s) => s,
            Err(errno) => {
                let _ = sys.close_fd(fd);
                let msg = format!("failed to do fstat: {}", String::from_utf8_lossy(&target));
                emit_stderr(sys, &format_ul_warn(program_name, msg.as_bytes(), errno));
                rc = 1;
                continue;
            }
        };
        let ftype = mode_file_type(st.mode);
        let file_size = if ftype == 0o060000 {
            match sys.blkdev_get_size_bytes(fd) {
                Ok(sz) => sz,
                Err(errno) => {
                    let _ = sys.close_fd(fd);
                    let msg = format!("failed ioctl to get size: {}", String::from_utf8_lossy(&target));
                    emit_stderr(sys, &format_ul_warn(program_name, msg.as_bytes(), errno));
                    rc = 1;
                    continue;
                }
            }
        } else if ftype == 0o100000 {
            st.size.max(0) as u64
        } else {
            let _ = sys.close_fd(fd);
            continue;
        };

        let mut row = FileRowState {
            name: target.clone(),
            file_size,
            ..Default::default()
        };

        match sys.cachestat_fd(fd) {
            Ok(cs) => {
                row.has_cstat = true;
                row.nr_cache = cs[0];
                row.nr_dirty = cs[1];
                row.nr_writeback = cs[2];
                row.nr_evicted = cs[3];
                row.nr_recently_evicted = cs[4];
                if show_total {
                    totals.nr_cache += row.nr_cache;
                    totals.nr_dirty += row.nr_dirty;
                    totals.nr_writeback += row.nr_writeback;
                    totals.nr_evicted += row.nr_evicted;
                    totals.nr_recently_evicted += row.nr_recently_evicted;
                    totals.has_cstat = true;
                }
            }
            Err(38) => match sys.mincore_resident_pages(fd, file_size, pagesize) {
                Ok(pages) => {
                    row.nr_cache = pages;
                    if show_total {
                        totals.nr_cache += pages;
                    }
                }
                Err((0, errno)) => {
                    let _ = sys.close_fd(fd);
                    let msg = format!("failed to do mmap: {}", String::from_utf8_lossy(&target));
                    emit_stderr(sys, &format_ul_warn(program_name, msg.as_bytes(), errno));
                    rc = 1;
                    continue;
                }
                Err((_, errno)) => {
                    let _ = sys.close_fd(fd);
                    let msg = format!("failed to do mincore: {}", String::from_utf8_lossy(&target));
                    emit_stderr(sys, &format_ul_warn(program_name, msg.as_bytes(), errno));
                    rc = 1;
                    continue;
                }
            },
            Err(errno) => {
                let msg = format!("failed to do cachestat: {}", String::from_utf8_lossy(&target));
                emit_stderr(sys, &format_ul_warn(program_name, msg.as_bytes(), errno));
                if errno == 1 {
                    let _ = sys.close_fd(fd);
                    rc = 1;
                    continue;
                }
                if let Ok(pages) = sys.mincore_resident_pages(fd, file_size, pagesize) {
                    row.nr_cache = pages;
                    if show_total {
                        totals.nr_cache += pages;
                    }
                } else {
                    let _ = sys.close_fd(fd);
                    rc = 1;
                    continue;
                }
            }
        }
        let _ = sys.close_fd(fd);
        if show_total {
            totals.file_size += file_size;
        }
        rows.push(row);
    }

    if show_total {
        rows.push(totals);
    }

    let mut out = Vec::new();
    if json {
        out.extend_from_slice(b"{\n   \"fincore\": [\n");
        if rows.is_empty() {
            out.push(b'\n');
        } else {
            for (r_idx, row) in rows.iter().enumerate() {
                out.extend_from_slice(b"      {\n");
                for (c_idx, &col) in columns.iter().enumerate() {
                    out.extend_from_slice(b"         \"");
                    for &b in col.name().as_bytes() {
                        out.push(b.to_ascii_lowercase());
                    }
                    out.extend_from_slice(b"\": ");
                    let val = cell_text(col, row, pagesize, bytes);
                    let is_num = col.is_pages()
                        || (bytes
                            && matches!(
                                col,
                                Col::Size | Col::Res | Col::Dirty | Col::Writeback | Col::Evicted | Col::RecentlyEvicted
                            ));
                    match val {
                        Some(v) if is_num => out.extend_from_slice(&v),
                        Some(v) => push_json_escaped(&mut out, &v),
                        None => out.extend_from_slice(b"null"),
                    }
                    if c_idx + 1 < columns.len() {
                        out.push(b',');
                    }
                    out.push(b'\n');
                }
                out.extend_from_slice(b"      }");
                if r_idx + 1 < rows.len() {
                    out.push(b',');
                }
                out.push(b'\n');
            }
        }
        out.extend_from_slice(b"   ]\n}\n");
    } else if !rows.is_empty() {
        let cells: Vec<Vec<Vec<u8>>> = rows
            .iter()
            .map(|r| {
                columns
                    .iter()
                    .map(|&c| cell_text(c, r, pagesize, bytes).unwrap_or_default())
                    .collect()
            })
            .collect();
        if raw {
            if !noheadings {
                for (i, &c) in columns.iter().enumerate() {
                    if i > 0 {
                        out.push(b' ');
                    }
                    out.extend_from_slice(c.name().as_bytes());
                }
                out.push(b'\n');
            }
            for row in &cells {
                for (i, cell) in row.iter().enumerate() {
                    if i > 0 {
                        out.push(b' ');
                    }
                    out.extend_from_slice(cell);
                }
                out.push(b'\n');
            }
        } else {
            let widths: Vec<usize> = columns
                .iter()
                .enumerate()
                .map(|(i, &col)| {
                    let wmax = cells.iter().map(|r| r[i].len()).max().unwrap_or(0);
                    scols_column_width(wmax, col.name().len(), col.whint(), noheadings)
                })
                .collect();
            let push_aligned = |dst: &mut Vec<u8>, val: &[u8], width: usize, right: bool, last: bool| {
                if last && !right {
                    dst.extend_from_slice(val);
                    return;
                }
                let pad = width.saturating_sub(val.len());
                if right {
                    dst.resize(dst.len() + pad, b' ');
                    dst.extend_from_slice(val);
                } else {
                    dst.extend_from_slice(val);
                    dst.resize(dst.len() + pad, b' ');
                }
            };
            if !noheadings {
                for (i, &col) in columns.iter().enumerate() {
                    if i > 0 {
                        out.push(b' ');
                    }
                    let last = i + 1 == columns.len();
                    push_aligned(&mut out, col.name().as_bytes(), widths[i], col.is_right(), last);
                }
                out.push(b'\n');
            }
            for row in &cells {
                for (i, cell) in row.iter().enumerate() {
                    if i > 0 {
                        out.push(b' ');
                    }
                    let last = i + 1 == columns.len();
                    push_aligned(&mut out, cell, widths[i], columns[i].is_right(), last);
                }
                out.push(b'\n');
            }
        }
    }

    if !out.is_empty() && write_stdout_checked(sys, program_name, &out, 1).is_err() {
        return 1;
    }
    rc
}
