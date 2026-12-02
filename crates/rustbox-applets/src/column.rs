// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    column_next_tab_stop, format_ul_version, format_ul_warn, parse_ul_u64_or_err,
};
use rustbox_sys::Sys;

use crate::common::{
    current_locale, emit_stderr, is_posixly_correct, read_all_stdin, write_stdout_checked,
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum ColMode {
    FillCols,
    FillRows,
    Table,
}

fn usage(program_name: &[u8]) -> Vec<u8> {
    let prog = core::str::from_utf8(rustbox_core::diag::short_program_name(program_name))
        .unwrap_or("column");
    format!(
        concat!(
            "\nUsage:\n",
            " {prog} [options] [<file>...]\n\n",
            "Columnate lists.\n\n",
            "Options:\n",
            " -t, --table                      create a table\n",
            " -n, --table-name <name>          table name for JSON output\n",
            " -O, --table-order <columns>      specify order of output columns\n",
            "     --table-colorscheme <name>   specify color scheme name\n",
            " -C, --table-column <properties>  define column\n",
            " -N, --table-columns <names>      comma separated columns names\n",
            " -l, --table-columns-limit <num>  maximal number of input columns\n",
            " -E, --table-noextreme <columns>  don't count long text in these columns\n",
            "                                    to the column's width\n",
            " -d, --table-noheadings           don't print header\n",
            " -m, --table-maxout               fill all available space\n",
            " -e, --table-header-repeat        repeat header for each page\n",
            " -K, --table-header-as-columns    use the first row as table header\n",
            " -H, --table-hide <columns>       don't print the columns\n",
            " -R, --table-right <columns>      right align text in these columns\n",
            " -T, --table-truncate <columns>   truncate text in the columns when necessary\n",
            " -W, --table-wrap <columns>       wrap text in the columns when necessary\n",
            "     --wrap-separator <string>    wrap at this separator (requires --table-wrap)\n",
            " -L, --keep-empty-lines           don't ignore empty lines\n",
            " -J, --json                       use JSON output format for table\n\n",
            " -r, --tree <column>              column to use tree-like output for the table\n",
            " -i, --tree-id <column>           line ID to specify child-parent relation\n",
            " -p, --tree-parent <column>       parent to specify child-parent relation\n\n",
            " -c, --output-width <width>       width of output in number of characters\n",
            " -o, --output-separator <string>  columns separator for table output\n",
            "                                    (default is two spaces)\n",
            " -s, --input-separator, --separator <string>\n",
            "                                    possible table delimiters\n",
            " -x, --fillrows                   fill rows before columns\n",
            " -S, --use-spaces <number>        minimal whitespaces between columns (no tabs)\n\n",
            "     --color[=<when>]             colorize output (auto, always or never)\n",
            "                                    colors are enabled by default\n\n",
            " -h, --help                       display this help\n",
            " -V, --version                    display version\n\n",
            "For more details see column(1).\n"
        ),
        prog = prog
    )
    .into_bytes()
}

fn read_inputs(
    program_name: &[u8],
    operands: &[&[u8]],
    sys: &mut dyn Sys,
) -> Result<(Vec<u8>, bool), i32> {
    if operands.is_empty() {
        return read_all_stdin(sys).map(|v| (v, false)).map_err(|e| {
            emit_stderr(sys, &format_ul_warn(program_name, b"read failed", e));
            1
        });
    }
    let mut all = Vec::new();
    let mut had_err = false;
    for &path in operands {
        if path == b"-" {
            match read_all_stdin(sys) {
                Ok(v) => all.extend_from_slice(&v),
                Err(e) => {
                    emit_stderr(sys, &format_ul_warn(program_name, b"-", e));
                    had_err = true;
                }
            }
            continue;
        }
        match sys.read_file(path) {
            Ok(v) => {
                if !v.is_empty() && !v.ends_with(b"\n") && !all.is_empty() && !all.ends_with(b"\n") {
                    all.push(b'\n');
                }
                all.extend_from_slice(&v);
            }
            Err(e) => {
                emit_stderr(sys, &format_ul_warn(program_name, path, e));
                had_err = true;
            }
        }
    }
    Ok((all, had_err))
}

fn split_fields(line: &[u8], seps: &[u8], limit: usize) -> Vec<Vec<u8>> {
    let is_sep = |b: u8| seps.contains(&b);
    let mut cells = Vec::new();
    let mut i = 0usize;
    while i < line.len() && is_sep(line[i]) {
        i += 1;
    }
    while i < line.len() {
        if limit > 0 && cells.len() + 1 == limit {
            cells.push(line[i..].to_vec());
            break;
        }
        let start = i;
        while i < line.len() && !is_sep(line[i]) {
            i += 1;
        }
        cells.push(line[start..i].to_vec());
        while i < line.len() && is_sep(line[i]) {
            i += 1;
        }
    }
    cells
}

fn json_escape_push(out: &mut Vec<u8>, bytes: &[u8]) {
    out.push(b'"');
    for &b in bytes {
        match b {
            b'"' => out.extend_from_slice(b"\\\""),
            b'\\' => out.extend_from_slice(b"\\\\"),
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\r' => out.extend_from_slice(b"\\r"),
            b'\t' => out.extend_from_slice(b"\\t"),
            0..=0x1f => {
                let s = format!("\\u{:04x}", b);
                out.extend_from_slice(s.as_bytes());
            }
            _ => out.push(b),
        }
    }
    out.push(b'"');
}

fn render_columns(
    lines: &[Vec<u8>],
    termwidth: usize,
    fillrows: bool,
    tab_spaces: Option<usize>,
) -> Vec<u8> {
    let mut out = Vec::new();
    if lines.is_empty() {
        return out;
    }
    let max_raw = lines.iter().map(|l| l.len()).max().unwrap_or(0);
    let maxlength = match tab_spaces {
        Some(n) => max_raw.saturating_add(n.max(1)),
        None => column_next_tab_stop(max_raw as u32) as usize,
    };
    let numcols = (termwidth / maxlength.max(1)).max(1);
    if numcols <= 1 {
        for l in lines {
            out.extend_from_slice(l);
            out.push(b'\n');
        }
        return out;
    }

    let numrows = lines.len().div_ceil(numcols);
    for row in 0..numrows {
        let mut chcnt = 0usize;
        for col in 0..numcols {
            let idx = if fillrows {
                row * numcols + col
            } else {
                col * numrows + row
            };
            if idx >= lines.len() {
                continue;
            }
            let next_idx = if fillrows {
                if col + 1 < numcols { row * numcols + col + 1 } else { lines.len() }
            } else if col + 1 < numcols {
                (col + 1) * numrows + row
            } else {
                lines.len()
            };
            let is_last_in_row = next_idx >= lines.len() || col + 1 == numcols;

            out.extend_from_slice(&lines[idx]);
            if is_last_in_row {
                break;
            }
            chcnt += lines[idx].len();
            let basecol = (col + 1) * maxlength;
            if let Some(_) = tab_spaces {
                let pad = basecol.saturating_sub(chcnt).max(1);
                for _ in 0..pad {
                    out.push(b' ');
                }
                chcnt += pad;
            } else {
                loop {
                    let next_tab = column_next_tab_stop(chcnt as u32) as usize;
                    if next_tab > basecol {
                        break;
                    }
                    out.push(b'\t');
                    chcnt = next_tab;
                }
                while chcnt < basecol {
                    out.push(b' ');
                    chcnt += 1;
                }
            }
        }
        out.push(b'\n');
    }
    out
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    const OPT_COLORSCHEME: i32 = 256;
    const OPT_WRAP_SEP: i32 = 257;
    const OPT_COLOR: i32 = 258;

    let specs = [
        OptSpec { long: "table", short: Some(b't'), arg_kind: OptArgKind::None, val: b't' as i32 },
        OptSpec { long: "table-name", short: Some(b'n'), arg_kind: OptArgKind::Required, val: b'n' as i32 },
        OptSpec { long: "table-order", short: Some(b'O'), arg_kind: OptArgKind::Required, val: b'O' as i32 },
        OptSpec { long: "table-colorscheme", short: None, arg_kind: OptArgKind::Required, val: OPT_COLORSCHEME },
        OptSpec { long: "table-column", short: Some(b'C'), arg_kind: OptArgKind::Required, val: b'C' as i32 },
        OptSpec { long: "table-columns", short: Some(b'N'), arg_kind: OptArgKind::Required, val: b'N' as i32 },
        OptSpec { long: "table-columns-limit", short: Some(b'l'), arg_kind: OptArgKind::Required, val: b'l' as i32 },
        OptSpec { long: "table-noextreme", short: Some(b'E'), arg_kind: OptArgKind::Required, val: b'E' as i32 },
        OptSpec { long: "table-noheadings", short: Some(b'd'), arg_kind: OptArgKind::None, val: b'd' as i32 },
        OptSpec { long: "table-maxout", short: Some(b'm'), arg_kind: OptArgKind::None, val: b'm' as i32 },
        OptSpec { long: "table-header-repeat", short: Some(b'e'), arg_kind: OptArgKind::None, val: b'e' as i32 },
        OptSpec { long: "table-header-as-columns", short: Some(b'K'), arg_kind: OptArgKind::None, val: b'K' as i32 },
        OptSpec { long: "table-hide", short: Some(b'H'), arg_kind: OptArgKind::Required, val: b'H' as i32 },
        OptSpec { long: "table-right", short: Some(b'R'), arg_kind: OptArgKind::Required, val: b'R' as i32 },
        OptSpec { long: "table-truncate", short: Some(b'T'), arg_kind: OptArgKind::Required, val: b'T' as i32 },
        OptSpec { long: "table-wrap", short: Some(b'W'), arg_kind: OptArgKind::Required, val: b'W' as i32 },
        OptSpec { long: "wrap-separator", short: None, arg_kind: OptArgKind::Required, val: OPT_WRAP_SEP },
        OptSpec { long: "keep-empty-lines", short: Some(b'L'), arg_kind: OptArgKind::None, val: b'L' as i32 },
        OptSpec { long: "table-empty-lines", short: None, arg_kind: OptArgKind::None, val: b'L' as i32 },
        OptSpec { long: "json", short: Some(b'J'), arg_kind: OptArgKind::None, val: b'J' as i32 },
        OptSpec { long: "tree", short: Some(b'r'), arg_kind: OptArgKind::Required, val: b'r' as i32 },
        OptSpec { long: "tree-id", short: Some(b'i'), arg_kind: OptArgKind::Required, val: b'i' as i32 },
        OptSpec { long: "tree-parent", short: Some(b'p'), arg_kind: OptArgKind::Required, val: b'p' as i32 },
        OptSpec { long: "output-width", short: Some(b'c'), arg_kind: OptArgKind::Required, val: b'c' as i32 },
        OptSpec { long: "columns", short: None, arg_kind: OptArgKind::Required, val: b'c' as i32 },
        OptSpec { long: "output-separator", short: Some(b'o'), arg_kind: OptArgKind::Required, val: b'o' as i32 },
        OptSpec { long: "input-separator", short: Some(b's'), arg_kind: OptArgKind::Required, val: b's' as i32 },
        OptSpec { long: "separator", short: None, arg_kind: OptArgKind::Required, val: b's' as i32 },
        OptSpec { long: "fillrows", short: Some(b'x'), arg_kind: OptArgKind::None, val: b'x' as i32 },
        OptSpec { long: "use-spaces", short: Some(b'S'), arg_kind: OptArgKind::Required, val: b'S' as i32 },
        OptSpec { long: "color", short: None, arg_kind: OptArgKind::Optional, val: OPT_COLOR },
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

    let mut mode = ColMode::FillCols;
    let mut termwidth: Option<usize> = None;
    let mut tab_spaces: Option<usize> = None;
    let mut in_seps: Vec<u8> = b" \t".to_vec();
    let mut out_sep: Vec<u8> = b"  ".to_vec();
    let mut keep_empty = false;
    let mut json = false;
    let mut no_headings = false;
    let mut col_names: Vec<Vec<u8>> = Vec::new();
    let mut col_limit: usize = 0;
    let mut table_name: Vec<u8> = b"table".to_vec();
    let mut header_as_cols = false;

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
                } else if v == b't' as i32 {
                    mode = ColMode::Table;
                } else if v == b'x' as i32 {
                    if mode != ColMode::Table {
                        mode = ColMode::FillRows;
                    }
                } else if v == b'c' as i32 {
                    let raw_c = arg.as_deref().unwrap_or(b"");
                    if raw_c == b"unlimited" {
                        termwidth = Some(0);
                    } else {
                        match parse_ul_u64_or_err(program_name, raw_c, b"invalid columns argument") {
                            Ok(n) => termwidth = Some((n as usize).max(1)),
                            Err(m) => {
                                emit_stderr(sys, &m);
                                return 1;
                            }
                        }
                    }
                } else if v == b'S' as i32 {
                    match parse_ul_u64_or_err(program_name, arg.as_deref().unwrap_or(b""), b"invalid spaces number argument") {
                        Ok(n) => tab_spaces = Some(n as usize),
                        Err(m) => {
                            emit_stderr(sys, &m);
                            return 1;
                        }
                    }
                } else if v == b's' as i32 {
                    in_seps = arg.unwrap_or_default().to_vec();
                } else if v == b'o' as i32 {
                    out_sep = arg.unwrap_or_default().to_vec();
                } else if v == b'L' as i32 {
                    keep_empty = true;
                } else if v == b'J' as i32 {
                    json = true;
                    mode = ColMode::Table;
                } else if v == b'd' as i32 {
                    no_headings = true;
                } else if v == b'n' as i32 {
                    table_name = arg.unwrap_or_default().to_vec();
                } else if v == b'N' as i32 {
                    col_names = arg
                        .as_deref()
                        .unwrap_or(b"")
                        .split(|&b| b == b',')
                        .map(|s| s.to_vec())
                        .collect();
                } else if v == b'l' as i32 {
                    match parse_ul_u64_or_err(program_name, arg.as_deref().unwrap_or(b""), b"invalid columns limit") {
                        Ok(n) => col_limit = n as usize,
                        Err(m) => {
                            emit_stderr(sys, &m);
                            return 1;
                        }
                    }
                } else if v == b'K' as i32 {
                    header_as_cols = true;
                }
            }
        }
    }

    let (input, mut had_err) = match read_inputs(program_name, &parsed.operands, sys) {
        Ok(res) => res,
        Err(rc) => return rc,
    };

    let width = termwidth.unwrap_or_else(|| {
        if sys.is_tty(1) {
            sys.tiocgwinsz_fd(1).map(|(_, c)| usize::from(c)).unwrap_or(80)
        } else {
            80
        }
    });

    let mut raw_lines: Vec<Vec<u8>> = Vec::new();
    for mut line in input.split(|&b| b == b'\n') {
        if line.ends_with(b"\r") {
            line = &line[..line.len() - 1];
        }
        let is_blank = line.iter().all(|b| *b == b' ' || *b == b'\t');
        if is_blank && !keep_empty {
            continue;
        }
        raw_lines.push(line.to_vec());
    }

    if raw_lines.is_empty() {
        return if had_err { 1 } else { 0 };
    }

    let output = match mode {
        ColMode::FillCols => render_columns(&raw_lines, width, false, tab_spaces),
        ColMode::FillRows => render_columns(&raw_lines, width, true, tab_spaces),
        ColMode::Table => {
            let mut rows: Vec<Vec<Vec<u8>>> = raw_lines
                .iter()
                .map(|l| split_fields(l, &in_seps, col_limit))
                .collect();
            if header_as_cols && !rows.is_empty() && col_names.is_empty() {
                col_names = rows.remove(0);
            }
            let ncols = rows.iter().map(|r| r.len()).max().unwrap_or(0).max(col_names.len());
            if json {
                let mut out = b"{\n   ".to_vec();
                json_escape_push(&mut out, &table_name);
                out.extend_from_slice(b": [\n");
                for (ridx, row) in rows.iter().enumerate() {
                    out.extend_from_slice(b"      {");
                    for cidx in 0..ncols {
                        if cidx > 0 {
                            out.extend_from_slice(b", ");
                        }
                        let key = col_names
                            .get(cidx)
                            .filter(|k| !k.is_empty())
                            .cloned()
                            .unwrap_or_else(|| format!("col{}", cidx + 1).into_bytes());
                        json_escape_push(&mut out, &key);
                        out.push(b':');
                        let val = row.get(cidx).map(|v| v.as_slice()).unwrap_or(b"");
                        json_escape_push(&mut out, val);
                    }
                    out.push(b'}');
                    if ridx + 1 < rows.len() {
                        out.push(b',');
                    }
                    out.push(b'\n');
                }
                out.extend_from_slice(b"   ]\n}\n");
                out
            } else {
                let mut widths = vec![0usize; ncols];
                if !col_names.is_empty() && !no_headings {
                    for (c, name) in col_names.iter().enumerate() {
                        widths[c] = widths[c].max(name.len());
                    }
                }
                for row in &rows {
                    for (c, cell) in row.iter().enumerate() {
                        widths[c] = widths[c].max(cell.len());
                    }
                }
                let mut out = Vec::new();
                if !col_names.is_empty() && !no_headings {
                    for c in 0..ncols {
                        if c > 0 {
                            out.extend_from_slice(&out_sep);
                        }
                        let cell = col_names.get(c).map(|v| v.as_slice()).unwrap_or(b"");
                        out.extend_from_slice(cell);
                        if c + 1 < ncols {
                            for _ in cell.len()..widths[c] {
                                out.push(b' ');
                            }
                        }
                    }
                    out.push(b'\n');
                }
                for row in &rows {
                    let last_nonempty = row.iter().rposition(|c| !c.is_empty()).unwrap_or(0);
                    let row_cols = row.len().min(ncols);
                    for c in 0..row_cols {
                        if c > 0 && c <= last_nonempty {
                            out.extend_from_slice(&out_sep);
                        } else if c > 0 && row[c].is_empty() {
                            break;
                        }
                        let cell = row[c].as_slice();
                        out.extend_from_slice(cell);
                        if c < last_nonempty {
                            for _ in cell.len()..widths[c] {
                                out.push(b' ');
                            }
                        }
                    }
                    out.push(b'\n');
                }
                out
            }
        }
    };

    if write_stdout_checked(sys, program_name, &output, 1).is_err() {
        had_err = true;
    }
    if had_err { 1 } else { 0 }
}
