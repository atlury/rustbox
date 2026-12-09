// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::locale::LocaleKind;
use rustbox_core::mcel::decode_utf8_char;
use rustbox_core::util_linux::{column_next_tab_stop, format_ul_version, format_ul_warn, format_ul_warnx};
use rustbox_core::wc_core::unicode_char_width;
use rustbox_sys::Sys;

use crate::common::{
    current_locale, emit_stderr, finish_stdout, is_posixly_correct, write_stdout_checked,
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum ColMode {
    FillCols,
    FillRows,
    Table,
}

#[derive(Clone, Default)]
struct ColSpec {
    name: Vec<u8>,
    hidden: bool,
    right: bool,
    trunc: bool,
    width: usize,
}

const OPT_INPUT_SEP: i32 = 256;

const COLUMN_SPECS: [OptSpec<'static>; 21] = [
    OptSpec::flag("table", b't'),
    OptSpec::req("table-name", b'n'),
    OptSpec::req("table-order", b'O'),
    OptSpec::req("table-columns", b'N'),
    OptSpec::req("table-columns-limit", b'l'),
    OptSpec::flag("table-noheadings", b'd'),
    OptSpec::flag("table-header-repeat", b'e'),
    OptSpec::flag("table-header-as-columns", b'K'),
    OptSpec::req("table-hide", b'H'),
    OptSpec::req("table-right", b'R'),
    OptSpec::req("table-truncate", b'T'),
    OptSpec::flag("keep-empty-lines", b'L'),
    OptSpec::flag("json", b'J'),
    OptSpec::req("output-width", b'c'),
    OptSpec::req("output-separator", b'o'),
    OptSpec::req("separator", b's'),
    OptSpec::long_req("input-separator", OPT_INPUT_SEP),
    OptSpec::flag("fillrows", b'x'),
    OptSpec::req("use-spaces", b'S'),
    OptSpec::flag("help", b'h'),
    OptSpec::flag("version", b'V'),
];

fn usage(program_name: &[u8]) -> Vec<u8> {
    let prog = core::str::from_utf8(short_program_name(program_name)).unwrap_or("column");
    format!(
        "Usage: {prog} [options] [<file>...]\n\
         Columnate lists and format tables.\n\n\
         Options:\n\
          -t, --table                      create a table\n\
          -n, --table-name <name>          table name for JSON output\n\
          -O, --table-order <columns>      specify order of output columns\n\
          -N, --table-columns <names>      comma-separated column names\n\
          -l, --table-columns-limit <num>  maximal number of input columns\n\
          -d, --table-noheadings           do not print header\n\
          -e, --table-header-repeat        repeat header for each page\n\
          -K, --table-header-as-columns    use first row as table header\n\
          -H, --table-hide <columns>       do not print the columns\n\
          -R, --table-right <columns>      right-align text in these columns\n\
          -T, --table-truncate <columns>   truncate text in these columns\n\
          -L, --keep-empty-lines           do not ignore empty lines\n\
          -J, --json                       use JSON output format for table\n\
          -c, --output-width <width>       width of output in characters\n\
          -o, --output-separator <string>  column separator for table output\n\
          -s, --separator <string>         input table delimiters\n\
          -x, --fillrows                   fill rows before columns\n\
          -S, --use-spaces <number>        minimal spaces between columns\n\
          -h, --help                       display this help\n\
          -V, --version                    display version\n"
    )
    .into_bytes()
}

fn parse_usize_strict(s: &[u8]) -> Option<usize> {
    if s.is_empty() {
        return None;
    }
    let mut v = 0usize;
    for &b in s {
        if !b.is_ascii_digit() {
            return None;
        }
        v = v.checked_mul(10)?.checked_add((b - b'0') as usize)?;
    }
    Some(v)
}

fn display_width(s: &[u8], utf8: bool) -> usize {
    let mut w = 0usize;
    let mut i = 0usize;
    while i < s.len() {
        if s[i] == 0x1b && i + 1 < s.len() && s[i + 1] == b'[' {
            i += 2;
            while i < s.len() && !(0x40..=0x7e).contains(&s[i]) {
                i += 1;
            }
            if i < s.len() {
                i += 1;
            }
            continue;
        }
        let b = s[i];
        if b == b'\t' {
            w = column_next_tab_stop(u32::try_from(w).unwrap_or(u32::MAX)) as usize;
            i += 1;
        } else if b < 0x20 || b == 0x7f {
            i += 1;
        } else if utf8 && b >= 0x80 {
            if let Some((ch, len)) = decode_utf8_char(&s[i..]) {
                w += unicode_char_width(ch as u32);
                i += len;
            } else {
                w += 1;
                i += 1;
            }
        } else {
            w += 1;
            i += 1;
        }
    }
    w
}

fn truncate_cell(s: &[u8], max_w: usize, utf8: bool) -> Vec<u8> {
    let mut out = Vec::new();
    let mut w = 0usize;
    let mut i = 0usize;
    while i < s.len() {
        if s[i] == 0x1b && i + 1 < s.len() && s[i + 1] == b'[' {
            let start = i;
            i += 2;
            while i < s.len() && !(0x40..=0x7e).contains(&s[i]) {
                i += 1;
            }
            if i < s.len() {
                i += 1;
            }
            out.extend_from_slice(&s[start..i]);
            continue;
        }
        let (cw, clen) = if utf8 && s[i] >= 0x80 {
            if let Some((ch, len)) = decode_utf8_char(&s[i..]) {
                (unicode_char_width(ch as u32), len)
            } else {
                (1, 1)
            }
        } else if s[i] < 0x20 || s[i] == 0x7f {
            (0, 1)
        } else {
            (1, 1)
        };
        if w + cw > max_w {
            break;
        }
        w += cw;
        out.extend_from_slice(&s[i..i + clen]);
        i += clen;
    }
    out
}

fn contains_delim(delims: Option<&[u8]>, ch: char, raw_b: u8) -> bool {
    match delims {
        None => matches!(raw_b, b' ' | b'\t'),
        Some(d) => {
            let mut buf = [0u8; 4];
            let needle = ch.encode_utf8(&mut buf).as_bytes();
            if needle.len() == 1 {
                d.contains(&raw_b)
            } else {
                d.windows(needle.len()).any(|w| w == needle)
            }
        }
    }
}

fn split_table_row(line: &[u8], sep: Option<&[u8]>, limit: usize, utf8: bool) -> Vec<Vec<u8>> {
    let mut fields: Vec<Vec<u8>> = Vec::new();
    let merge_runs = sep.is_none();
    let mut i = 0usize;

    if merge_runs {
        while i < line.len() && matches!(line[i], b' ' | b'\t') {
            i += 1;
        }
    }
    if i >= line.len() {
        return fields;
    }

    let mut cur_start = i;
    while i < line.len() {
        if limit > 0 && fields.len() + 1 >= limit {
            fields.push(line[cur_start..].to_vec());
            return fields;
        }
        let (ch, clen) = if utf8 && line[i] >= 0x80 {
            decode_utf8_char(&line[i..]).unwrap_or((line[i] as char, 1))
        } else {
            (line[i] as char, 1)
        };
        if contains_delim(sep, ch, line[i]) {
            fields.push(line[cur_start..i].to_vec());
            i += clen;
            if merge_runs {
                while i < line.len() && matches!(line[i], b' ' | b'\t') {
                    i += 1;
                }
                if i >= line.len() {
                    return fields;
                }
            }
            cur_start = i;
        } else {
            i += clen;
        }
    }
    fields.push(line[cur_start..].to_vec());
    fields
}

fn resolve_col_selector(cols: &[ColSpec], token: &[u8]) -> Option<usize> {
    if token == b"0" {
        return None;
    }
    if let Some(n) = parse_usize_strict(token) {
        if n >= 1 && n <= cols.len() {
            return Some(n - 1);
        }
    }
    cols.iter().position(|c| !c.name.is_empty() && c.name.eq_ignore_ascii_case(token))
}

fn apply_col_list<F: FnMut(&mut ColSpec)>(cols: &mut [ColSpec], list: &[u8], mut f: F) {
    for tok in list.split(|&b| b == b',') {
        if tok.is_empty() {
            continue;
        }
        if tok == b"0" {
            for c in cols.iter_mut() {
                f(c);
            }
        } else if let Some(idx) = resolve_col_selector(cols, tok) {
            f(&mut cols[idx]);
        }
    }
}

fn pad_grid_gap(out: &mut Vec<u8>, cur_w: usize, target_w: usize, min_spaces: Option<usize>) {
    if cur_w >= target_w {
        return;
    }
    if let Some(_) = min_spaces {
        out.resize(out.len() + (target_w - cur_w), b' ');
        return;
    }
    let mut pos = cur_w;
    while (column_next_tab_stop(u32::try_from(pos).unwrap_or(u32::MAX)) as usize) <= target_w {
        out.push(b'\t');
        pos = column_next_tab_stop(u32::try_from(pos).unwrap_or(u32::MAX)) as usize;
    }
    while pos < target_w {
        out.push(b' ');
        pos += 1;
    }
}

fn format_grid(
    entries: &[Vec<u8>],
    term_width: usize,
    fill_rows: bool,
    min_spaces: Option<usize>,
    utf8: bool,
) -> Vec<u8> {
    if entries.is_empty() {
        return Vec::new();
    }
    let max_w = entries.iter().map(|e| display_width(e, utf8)).max().unwrap_or(0);
    let col_w = match min_spaces {
        Some(sp) => max_w.saturating_add(sp.max(1)),
        None => ((max_w + 8) & !7).max(8),
    };
    let ncols = if col_w == 0 || col_w >= term_width {
        1
    } else {
        (term_width / col_w).max(1)
    };
    let mut out = Vec::new();
    if ncols == 1 {
        for e in entries {
            push_bytes!(out, e, b'\n');
        }
        return out;
    }

    if fill_rows {
        for row in entries.chunks(ncols) {
            for (ci, item) in row.iter().enumerate() {
                out.extend_from_slice(item);
                if ci + 1 < row.len() {
                    let w = display_width(item, utf8);
                    pad_grid_gap(&mut out, w, col_w, min_spaces);
                }
            }
            out.push(b'\n');
        }
    } else {
        let nrows = entries.len().div_ceil(ncols);
        for r in 0..nrows {
            let mut last_c = 0usize;
            for c in 0..ncols {
                if c * nrows + r < entries.len() {
                    last_c = c;
                }
            }
            for c in 0..=last_c {
                let idx = c * nrows + r;
                let item = &entries[idx];
                out.extend_from_slice(item);
                if c < last_c {
                    let w = display_width(item, utf8);
                    pad_grid_gap(&mut out, w, col_w, min_spaces);
                }
            }
            out.push(b'\n');
        }
    }
    out
}

fn push_json_escaped(out: &mut Vec<u8>, s: &[u8]) {
    out.push(b'"');
    for &b in s {
        match b {
            b'"' => out.extend_from_slice(b"\\\""),
            b'\\' => out.extend_from_slice(b"\\\\"),
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\r' => out.extend_from_slice(b"\\r"),
            b'\t' => out.extend_from_slice(b"\\t"),
            c if c < 0x20 => out.extend_from_slice(format!("\\u{c:04x}").as_bytes()),
            c => out.push(c),
        }
    }
    out.push(b'"');
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let loc = current_locale(sys);
    let utf8 = loc == LocaleKind::Utf8;
    let mut mode = ColMode::FillCols;
    let mut table_name: Vec<u8> = b"table".to_vec();
    let mut col_names_arg: Option<Vec<u8>> = None;
    let mut order_arg: Option<Vec<u8>> = None;
    let mut hide_args: Vec<Vec<u8>> = Vec::new();
    let mut right_args: Vec<Vec<u8>> = Vec::new();
    let mut trunc_args: Vec<Vec<u8>> = Vec::new();
    let mut col_limit: usize = 0;
    let mut no_headings = false;
    let mut header_repeat = false;
    let mut header_as_cols = false;
    let mut keep_empty = false;
    let mut json_mode = false;
    let mut width_opt: Option<usize> = None;
    let mut out_sep: Vec<u8> = b"  ".to_vec();
    let mut in_sep: Option<Vec<u8>> = None;
    let mut min_spaces: Option<usize> = None;

    let parsed = match parse_getopt_long(
        program_name,
        args,
        &COLUMN_SPECS,
        GetoptMode::Permute,
        is_posixly_correct(sys),
        loc,
    ) {
        Ok(p) => p,
        Err(err) => {
            emit_stderr(sys, &err.stderr);
            return 1;
        }
    };

    for ev in parsed.events {
        match ev {
            OptEvent::Option { val, .. } if val == b't' as i32 => mode = ColMode::Table,
            OptEvent::Option { val, .. } if val == b'x' as i32 => {
                if mode != ColMode::Table {
                    mode = ColMode::FillRows;
                }
            }
            OptEvent::Option { val, arg: Some(a) } if val == b'n' as i32 => table_name = a.to_vec(),
            OptEvent::Option { val, arg: Some(a) } if val == b'O' as i32 => order_arg = Some(a.to_vec()),
            OptEvent::Option { val, arg: Some(a) } if val == b'N' as i32 => col_names_arg = Some(a.to_vec()),
            OptEvent::Option { val, arg: Some(a) } if val == b'l' as i32 => {
                let Some(n) = parse_usize_strict(a).filter(|&n| n > 0) else {
                    emit_stderr(sys, &format_ul_warnx(program_name, b"columns limit must be greater than zero"));
                    return 1;
                };
                col_limit = n;
            }
            OptEvent::Option { val, .. } if val == b'd' as i32 => no_headings = true,
            OptEvent::Option { val, .. } if val == b'e' as i32 => header_repeat = true,
            OptEvent::Option { val, .. } if val == b'K' as i32 => header_as_cols = true,
            OptEvent::Option { val, arg: Some(a) } if val == b'H' as i32 => hide_args.push(a.to_vec()),
            OptEvent::Option { val, arg: Some(a) } if val == b'R' as i32 => right_args.push(a.to_vec()),
            OptEvent::Option { val, arg: Some(a) } if val == b'T' as i32 => trunc_args.push(a.to_vec()),
            OptEvent::Option { val, .. } if val == b'L' as i32 => keep_empty = true,
            OptEvent::Option { val, .. } if val == b'J' as i32 => {
                json_mode = true;
                mode = ColMode::Table;
            }
            OptEvent::Option { val, arg: Some(a) } if val == b'c' as i32 => {
                let Some(w) = parse_usize_strict(a) else {
                    emit_stderr(sys, &format_ul_warnx(program_name, b"invalid columns argument"));
                    return 1;
                };
                width_opt = Some(w);
            }
            OptEvent::Option { val, arg: Some(a) } if val == b'o' as i32 => out_sep = a.to_vec(),
            OptEvent::Option { val, arg: Some(a) } if val == b's' as i32 || val == OPT_INPUT_SEP => {
                in_sep = Some(a.to_vec());
            }
            OptEvent::Option { val, arg: Some(a) } if val == b'S' as i32 => {
                let Some(sp) = parse_usize_strict(a) else {
                    emit_stderr(sys, &format_ul_warnx(program_name, b"invalid spaces argument"));
                    return 1;
                };
                min_spaces = Some(sp);
            }
            OptEvent::Option { val, .. } if val == b'h' as i32 => {
                return match write_stdout_checked(sys, program_name, &usage(program_name), 1) {
                    Ok(()) => 0,
                    Err(c) => c,
                };
            }
            OptEvent::Help => {
                return match write_stdout_checked(sys, program_name, &usage(program_name), 1) {
                    Ok(()) => 0,
                    Err(c) => c,
                };
            }
            OptEvent::Option { val, .. } if val == b'V' as i32 => {
                return match write_stdout_checked(sys, program_name, &format_ul_version(program_name), 1) {
                    Ok(()) => 0,
                    Err(c) => c,
                };
            }
            OptEvent::Version => {
                return match write_stdout_checked(sys, program_name, &format_ul_version(program_name), 1) {
                    Ok(()) => 0,
                    Err(c) => c,
                };
            }
            _ => {}
        }
    }

    let mut budget = crate::security_gate::resource_budget_for_env(b"column", sys);
    if min_spaces.is_some_and(|sp| (sp as u64) > budget.max_item_bytes || sp > 65536)
        || width_opt.is_some_and(|w| (w as u64) > budget.max_item_bytes)
        || (out_sep.len() as u64) > budget.max_item_bytes
    {
        emit_stderr(
            sys,
            &format_ul_warnx(program_name, b"column width or spacing exceeds resource budget"),
        );
        return 1;
    }
    let term_width = width_opt
        .unwrap_or_else(|| {
            sys.tiocgwinsz_fd(1)
                .ok()
                .map(|(_, cols)| usize::from(cols))
                .filter(|&c| c > 0)
                .unwrap_or(80)
        })
        .min(1_048_576);
    let mut raw_input = Vec::new();
    let mut had_err = false;

    let read_stream = |sys: &mut dyn Sys, fd: i32, dst: &mut Vec<u8>, max_bytes: u64| -> Result<(), i32> {
        let mut chunk = [0u8; 16384];
        loop {
            let r = if fd == 0 {
                sys.read_stdin(&mut chunk)
            } else {
                sys.read_fd(fd, &mut chunk)
            };
            match r {
                Ok(0) => return Ok(()),
                Ok(n) => {
                    if (dst.len().saturating_add(n) as u64) > max_bytes {
                        return Err(27);
                    }
                    dst.extend_from_slice(&chunk[..n]);
                }
                Err(4) => continue,
                Err(e) => return Err(e),
            }
        }
    };

    if parsed.operands.is_empty() {
        if let Err(e) = read_stream(sys, 0, &mut raw_input, budget.max_item_bytes) {
            emit_stderr(sys, &format_ul_warn(program_name, b"stdin", e));
            return 1;
        }
    } else {
        for &op in &parsed.operands {
            if op == b"-" {
                if let Err(e) = read_stream(sys, 0, &mut raw_input, budget.max_item_bytes) {
                    emit_stderr(sys, &format_ul_warn(program_name, op, e));
                    had_err = true;
                }
            } else {
                match sys.open_file_read(op) {
                    Ok(fd) => {
                        if let Err(e) = read_stream(sys, fd, &mut raw_input, budget.max_item_bytes) {
                            emit_stderr(sys, &format_ul_warn(program_name, op, e));
                            had_err = true;
                        }
                        let _ = sys.close_fd(fd);
                    }
                    Err(e) => {
                        emit_stderr(sys, &format_ul_warn(program_name, op, e));
                        had_err = true;
                    }
                }
            }
        }
    }

    if raw_input.is_empty() {
        return if had_err { 1 } else { 0 };
    }

    let mut lines: Vec<&[u8]> = Vec::new();
    for mut line in raw_input.split(|&b| b == b'\n') {
        if line.ends_with(b"\r") {
            line = &line[..line.len() - 1];
        }
        lines.push(line);
    }
    if raw_input.ends_with(b"\n") {
        lines.pop();
    }

    let out = match mode {
        ColMode::FillCols | ColMode::FillRows => {
            let mut entries = Vec::new();
            for l in lines {
                if l.is_empty() && !keep_empty {
                    continue;
                }
                if budget.record_entry().is_err() {
                    emit_stderr(sys, &format_ul_warnx(program_name, b"entry count exceeds resource budget"));
                    return 1;
                }
                entries.push(l.to_vec());
            }
            format_grid(&entries, term_width, mode == ColMode::FillRows, min_spaces, utf8)
        }
        ColMode::Table => {
            let mut rows: Vec<Vec<Vec<u8>>> = Vec::new();
            let mut max_cols = 0usize;
            let mut header_from_first: Option<Vec<Vec<u8>>> = None;

            for l in lines {
                if l.is_empty() && !keep_empty {
                    continue;
                }
                if budget.record_entry().is_err() {
                    emit_stderr(sys, &format_ul_warnx(program_name, b"row count exceeds resource budget"));
                    return 1;
                }
                let fields = if l.is_empty() {
                    vec![Vec::new()]
                } else {
                    split_table_row(l, in_sep.as_deref(), col_limit, utf8)
                };
                if fields.is_empty() && !keep_empty {
                    continue;
                }
                max_cols = max_cols.max(fields.len());
                if header_as_cols && header_from_first.is_none() {
                    header_from_first = Some(fields);
                } else {
                    rows.push(fields);
                }
            }

            let explicit_names: Vec<Vec<u8>> = col_names_arg
                .as_deref()
                .map(|s| s.split(|&b| b == b',').map(|p| p.to_vec()).collect())
                .or(header_from_first)
                .unwrap_or_default();
            max_cols = max_cols.max(explicit_names.len());
            if max_cols == 0 {
                return if had_err { 1 } else { 0 };
            }

            let mut cols: Vec<ColSpec> = (0..max_cols)
                .map(|i| ColSpec {
                    name: explicit_names.get(i).cloned().unwrap_or_default(),
                    ..ColSpec::default()
                })
                .collect();

            for h in &hide_args {
                apply_col_list(&mut cols, h, |c| c.hidden = true);
            }
            for r in &right_args {
                apply_col_list(&mut cols, r, |c| c.right = true);
            }
            for t in &trunc_args {
                apply_col_list(&mut cols, t, |c| c.trunc = true);
            }

            let order: Vec<usize> = if let Some(ref ord) = order_arg {
                let mut v = Vec::new();
                for tok in ord.split(|&b| b == b',') {
                    if let Some(idx) = resolve_col_selector(&cols, tok) {
                        if !v.contains(&idx) {
                            v.push(idx);
                        }
                    }
                }
                for i in 0..cols.len() {
                    if !v.contains(&i) {
                        v.push(i);
                    }
                }
                v
            } else {
                (0..cols.len()).collect()
            };

            let vis: Vec<usize> = order.into_iter().filter(|&i| !cols[i].hidden).collect();
            if vis.is_empty() {
                return if had_err { 1 } else { 0 };
            }

            if json_mode {
                let mut jout = Vec::new();
                jout.extend_from_slice(b"{\n   ");
                push_json_escaped(&mut jout, &table_name);
                jout.extend_from_slice(b": [\n");
                for (ri, row) in rows.iter().enumerate() {
                    jout.extend_from_slice(b"      {");
                    for (vi, &ci) in vis.iter().enumerate() {
                        if vi > 0 {
                            jout.push(b',');
                        }
                        jout.push(b' ');
                        let key = if cols[ci].name.is_empty() {
                            format!("{}", ci + 1).into_bytes()
                        } else {
                            cols[ci].name.iter().map(|b| b.to_ascii_lowercase()).collect()
                        };
                        push_json_escaped(&mut jout, &key);
                        jout.extend_from_slice(b": ");
                        let val = row.get(ci).map(|v| v.as_slice()).unwrap_or(b"");
                        push_json_escaped(&mut jout, val);
                    }
                    jout.extend_from_slice(if ri + 1 < rows.len() { b" },\n" } else { b" }\n" });
                }
                jout.extend_from_slice(b"   ]\n}\n");
                jout
            } else {
                let show_hdr = !no_headings && vis.iter().any(|&ci| !cols[ci].name.is_empty());
                for &ci in &vis {
                    let mut w = if show_hdr { display_width(&cols[ci].name, utf8) } else { 0 };
                    for r in &rows {
                        if let Some(cell) = r.get(ci) {
                            w = w.max(display_width(cell, utf8));
                        }
                    }
                    cols[ci].width = w;
                }

                // Apply truncation budget when `-T` columns exist and total width exceeds `term_width`
                let sep_w = display_width(&out_sep, utf8);
                if width_opt.is_some() && vis.iter().any(|&ci| cols[ci].trunc) {
                    let total_w: usize =
                        vis.iter().map(|&ci| cols[ci].width).sum::<usize>() + sep_w * vis.len().saturating_sub(1);
                    if total_w > term_width {
                        let mut excess = total_w - term_width;
                        for &ci in vis.iter().rev() {
                            if cols[ci].trunc && excess > 0 && cols[ci].width > 1 {
                                let cut = excess.min(cols[ci].width - 1);
                                cols[ci].width -= cut;
                                excess -= cut;
                            }
                        }
                    }
                }

                let mut tout = Vec::new();
                let emit_row = |buf: &mut Vec<u8>, cells: &[&[u8]]| {
                    for (vi, &ci) in vis.iter().enumerate() {
                        if vi > 0 {
                            buf.extend_from_slice(&out_sep);
                        }
                        let is_last = vi + 1 == vis.len();
                        let raw_c = cells[vi];
                        let owned;
                        let cell: &[u8] = if cols[ci].trunc && display_width(raw_c, utf8) > cols[ci].width {
                            owned = truncate_cell(raw_c, cols[ci].width, utf8);
                            &owned
                        } else {
                            raw_c
                        };
                        let vw = display_width(cell, utf8);
                        if cols[ci].right {
                            for _ in vw..cols[ci].width {
                                buf.push(b' ');
                            }
                            buf.extend_from_slice(cell);
                        } else {
                            buf.extend_from_slice(cell);
                            if !is_last {
                                for _ in vw..cols[ci].width {
                                    buf.push(b' ');
                                }
                            }
                        }
                    }
                    buf.push(b'\n');
                };

                if show_hdr {
                    let hdr_cells: Vec<&[u8]> = vis.iter().map(|&ci| cols[ci].name.as_slice()).collect();
                    emit_row(&mut tout, &hdr_cells);
                }
                for (ri, row) in rows.iter().enumerate() {
                    if show_hdr && header_repeat && ri > 0 && ri % 24 == 0 {
                        let hdr_cells: Vec<&[u8]> = vis.iter().map(|&ci| cols[ci].name.as_slice()).collect();
                        emit_row(&mut tout, &hdr_cells);
                    }
                    let row_cells: Vec<&[u8]> =
                        vis.iter().map(|&ci| row.get(ci).map_or(&b""[..], |v| v.as_slice())).collect();
                    emit_row(&mut tout, &row_cells);
                }
                tout
            }
        }
    };

    if !out.is_empty() && write_stdout_checked(sys, program_name, &out, 1).is_err() {
        return 1;
    }
    finish_stdout(sys, program_name, if had_err { 1 } else { 0 }, 1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustbox_sys::mock::MockSys;

    #[test]
    fn test_column_table_alignment_headers_hide_right_and_json() {
        let mut sys = MockSys::default();
        sys.stdin = b"alice:10:admin\nbob:250:user\n".to_vec();
        let rc = run(
            b"column",
            &[b"-t", b"-s", b":", b"-N", b"USER,ID,ROLE", b"-R", b"ID", b"-H", b"ROLE"],
            &mut sys,
        );
        assert_eq!(rc, 0);
        assert_eq!(
            core::str::from_utf8(&sys.stdout).unwrap(),
            "USER    ID\nalice   10\nbob    250\n"
        );

        let mut jsys = MockSys::default();
        jsys.stdin = b"a 1\nb 2\n".to_vec();
        assert_eq!(run(b"column", &[b"-J", b"-n", b"items", b"-N", b"K,V"], &mut jsys), 0);
        let j = core::str::from_utf8(&jsys.stdout).unwrap();
        assert!(j.contains("\"items\": [") && j.contains("\"k\": \"a\", \"v\": \"1\""));
    }

    #[test]
    fn test_column_grid_fillcols_and_fillrows() {
        let mut sys = MockSys::default();
        sys.stdin = b"1\n2\n3\n4\n".to_vec();
        assert_eq!(run(b"column", &[b"-c", b"6", b"-S", b"2"], &mut sys), 0);
        assert_eq!(sys.stdout, b"1  3\n2  4\n");

        let mut rsys = MockSys::default();
        rsys.stdin = b"1\n2\n3\n4\n".to_vec();
        assert_eq!(run(b"column", &[b"-x", b"-c", b"6", b"-S", b"2"], &mut rsys), 0);
        assert_eq!(rsys.stdout, b"1  2\n3  4\n");
    }
}
