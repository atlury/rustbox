// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::locale::LocaleKind;
use rustbox_core::util_linux::{
    column_next_tab_stop, format_ul_version, format_ul_warn, format_ul_warnx, parse_ul_s32_or_err,
    parse_ul_u64_or_err,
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
    Simple,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum JsonFmt {
    Pretty,
    Lines,
    Compact,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum JsonColType {
    Str,
    Number,
    Float,
    Bool,
}

#[derive(Clone)]
struct TableCol {
    seqnum: usize,
    name: Option<Vec<u8>>,
    width_hint: f64,
    strict_width: bool,
    trunc: bool,
    right: bool,
    wrap: bool,
    hidden: bool,
    no_extremes: bool,
    tree: bool,
    custom_wrap: bool,
    json_type: JsonColType,
    // computed statistics
    width: usize,
    width_min: usize,
    width_max: usize,
    width_avg: f64,
    width_dev: f64,
    width_treeart: usize,
}

impl TableCol {
    fn new(seqnum: usize) -> Self {
        TableCol {
            seqnum,
            name: None,
            width_hint: 0.0,
            strict_width: false,
            trunc: false,
            right: false,
            wrap: false,
            hidden: false,
            no_extremes: false,
            tree: false,
            custom_wrap: false,
            json_type: JsonColType::Str,
            width: 0,
            width_min: 0,
            width_max: 0,
            width_avg: 0.0,
            width_dev: 0.0,
            width_treeart: 0,
        }
    }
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
                if !v.is_empty() && !all.is_empty() && !all.ends_with(b"\n") {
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

fn encode_invalid_multibyte(line: &[u8], utf8: bool) -> Vec<u8> {
    if !utf8 || core::str::from_utf8(line).is_ok() {
        return line.to_vec();
    }
    let mut out = Vec::with_capacity(line.len() * 2);
    let mut i = 0usize;
    while i < line.len() {
        let b = line[i];
        if b < 0x80 {
            out.push(b);
            i += 1;
            continue;
        }
        let need = if (b & 0xe0) == 0xc0 {
            2
        } else if (b & 0xf0) == 0xe0 {
            3
        } else if (b & 0xf8) == 0xf0 {
            4
        } else {
            0
        };
        if need >= 2 && i + need <= line.len() && core::str::from_utf8(&line[i..i + need]).is_ok() {
            out.extend_from_slice(&line[i..i + need]);
            i += need;
        } else {
            let esc = format!("\\x{b:02x}");
            out.extend_from_slice(esc.as_bytes());
            i += 1;
        }
    }
    out
}

fn char_display_width(ch: char) -> usize {
    let cp = ch as u32;
    if cp < 0x20 || cp == 0x7f || (0x80..=0x9f).contains(&cp) {
        0
    } else {
        1
    }
}

/// Computes visual width, ignoring ANSI CSI (`\e[...m`), OSC (`\e]...\a` or `\e]...\e\\`),
/// SCS (`\e(B`, `\e)...`), and APC/DCS/PM sequences.
fn ansi_display_width(bytes: &[u8], utf8: bool) -> usize {
    let mut w = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == 0x1b && i + 1 < bytes.len() {
            let next = bytes[i + 1];
            match next {
                b'[' => {
                    // CSI: 0x30..=0x3f parameter bytes, 0x20..=0x2f intermediate, 0x40..=0x7e final
                    let mut j = i + 2;
                    while j < bytes.len() && (0x30..=0x3f).contains(&bytes[j]) {
                        j += 1;
                    }
                    while j < bytes.len() && (0x20..=0x2f).contains(&bytes[j]) {
                        j += 1;
                    }
                    if j < bytes.len() && (0x40..=0x7e).contains(&bytes[j]) {
                        i = j + 1;
                        continue;
                    }
                }
                b']' | b'_' | b'P' | b'^' => {
                    // OSC / APC / DCS / PM until BEL (\x07), ST (\x1b\\), or C1 ST (0x9c)
                    let mut j = i + 2;
                    let mut closed = false;
                    while j < bytes.len() {
                        if bytes[j] == 0x07 {
                            j += 1;
                            closed = true;
                            break;
                        } else if bytes[j] == 0x1b && j + 1 < bytes.len() && bytes[j + 1] == b'\\' {
                            j += 2;
                            closed = true;
                            break;
                        } else if utf8 && bytes[j] == 0x9c {
                            j += 1;
                            closed = true;
                            break;
                        }
                        j += 1;
                    }
                    if closed {
                        i = j;
                        continue;
                    }
                }
                0x20..=0x2f => {
                    // nF / SCS escape sequences like \x1b(B
                    let mut j = i + 2;
                    while j < bytes.len() && (0x20..=0x2f).contains(&bytes[j]) {
                        j += 1;
                    }
                    if j < bytes.len() && (0x30..=0x7e).contains(&bytes[j]) {
                        i = j + 1;
                        continue;
                    }
                }
                0x40..=0x5f => {
                    i += 2;
                    continue;
                }
                _ => {}
            }
        }
        if utf8 {
            if let Ok(s) = core::str::from_utf8(&bytes[i..]) {
                if let Some(ch) = s.chars().next() {
                    w += char_display_width(ch);
                    i += ch.len_utf8();
                    continue;
                }
            } else {
                let mut valid_len = 0usize;
                for len in 1..=4.min(bytes.len() - i) {
                    if core::str::from_utf8(&bytes[i..i + len]).is_ok() {
                        valid_len = len;
                    }
                }
                if valid_len > 0 {
                    if let Ok(s) = core::str::from_utf8(&bytes[i..i + valid_len]) {
                        for ch in s.chars() {
                            w += char_display_width(ch);
                        }
                    }
                    i += valid_len;
                    continue;
                }
            }
        }
        let b = bytes[i];
        if (0x20..=0x7e).contains(&b) {
            w += 1;
        }
        i += 1;
    }
    w
}

/// Truncate bytes so visual display width is at most `max_w`.
fn truncate_to_width(bytes: &[u8], max_w: usize, utf8: bool) -> Vec<u8> {
    if ansi_display_width(bytes, utf8) <= max_w {
        return bytes.to_vec();
    }
    let mut out = Vec::new();
    let mut w = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if utf8 && b >= 0x80 {
            if let Some(len) = (2..=4).find(|&l| i + l <= bytes.len() && core::str::from_utf8(&bytes[i..i + l]).is_ok()) {
                let ch = core::str::from_utf8(&bytes[i..i + len]).unwrap().chars().next().unwrap();
                let cw = char_display_width(ch);
                if w + cw > max_w {
                    break;
                }
                out.extend_from_slice(&bytes[i..i + len]);
                w += cw;
                i += len;
                continue;
            }
        }
        let cw = if (0x20..=0x7e).contains(&b) { 1 } else { 0 };
        if w + cw > max_w {
            break;
        }
        out.push(b);
        w += cw;
        i += 1;
    }
    out
}

/// Wrap bytes into chunks of visual display width <= `max_w` (when `max_w > 0`).
fn wrap_to_width(bytes: &[u8], max_w: usize, utf8: bool) -> Vec<Vec<u8>> {
    if max_w == 0 || bytes.is_empty() {
        return vec![bytes.to_vec()];
    }
    let mut lines = Vec::new();
    let mut cur = Vec::new();
    let mut w = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if utf8 && b >= 0x80 {
            if let Some(len) = (2..=4).find(|&l| i + l <= bytes.len() && core::str::from_utf8(&bytes[i..i + l]).is_ok()) {
                let ch = core::str::from_utf8(&bytes[i..i + len]).unwrap().chars().next().unwrap();
                let cw = char_display_width(ch);
                if w + cw > max_w && !cur.is_empty() {
                    lines.push(cur);
                    cur = Vec::new();
                    w = 0;
                }
                cur.extend_from_slice(&bytes[i..i + len]);
                w += cw;
                i += len;
                continue;
            }
        }
        let cw = if (0x20..=0x7e).contains(&b) { 1 } else { 0 };
        if w + cw > max_w && !cur.is_empty() {
            lines.push(cur);
            cur = Vec::new();
            w = 0;
        }
        cur.push(b);
        w += cw;
        i += 1;
    }
    if !cur.is_empty() || lines.is_empty() {
        lines.push(cur);
    }
    lines
}

fn split_fields(line: &[u8], seps: &[u8], greedy: bool, limit: usize) -> Vec<Vec<u8>> {
    let is_sep = |b: u8| seps.contains(&b);
    let mut cells = Vec::new();
    let mut i = 0usize;
    if greedy {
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
        return cells;
    }

    // Non-greedy local_wcstok: every single delimiter separates fields cleanly, preserving empty cells.
    loop {
        if limit > 0 && cells.len() + 1 == limit {
            cells.push(line[i..].to_vec());
            break;
        }
        let start = i;
        while i < line.len() && !is_sep(line[i]) {
            i += 1;
        }
        cells.push(line[start..i].to_vec());
        if i >= line.len() {
            break;
        }
        i += 1; // consume single delimiter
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
    use_spaces: bool,
    mincolsep: usize,
    utf8: bool,
) -> Vec<u8> {
    let mut out = Vec::new();
    if lines.is_empty() {
        return out;
    }
    let widths: Vec<usize> = lines.iter().map(|l| ansi_display_width(l, utf8)).collect();
    let max_vis = widths.iter().copied().max().unwrap_or(0);
    if termwidth > 0 && max_vis >= termwidth {
        for l in lines {
            out.extend_from_slice(l);
            out.push(b'\n');
        }
        return out;
    }

    let maxlength = if use_spaces {
        max_vis.saturating_add(mincolsep)
    } else {
        column_next_tab_stop(max_vis as u32) as usize
    };
    let mut numcols = (termwidth / maxlength.max(1)).max(1);
    if use_spaces && maxlength > 0 {
        let remains = termwidth % maxlength;
        if remains + mincolsep >= maxlength {
            numcols += 1;
        }
    }

    if fillrows {
        let mut chcnt = 0usize;
        let mut col = 0usize;
        let mut endcol = maxlength;
        for idx in 0..lines.len() {
            out.extend_from_slice(&lines[idx]);
            chcnt += widths[idx];
            if idx + 1 == lines.len() {
                break;
            }
            col += 1;
            if col == numcols {
                chcnt = 0;
                col = 0;
                endcol = maxlength;
                out.push(b'\n');
            } else {
                if use_spaces {
                    while chcnt < endcol {
                        out.push(b' ');
                        chcnt += 1;
                    }
                } else {
                    loop {
                        let next_tab = column_next_tab_stop(chcnt as u32) as usize;
                        if next_tab > endcol {
                            break;
                        }
                        out.push(b'\t');
                        chcnt = next_tab;
                    }
                }
                endcol += maxlength;
            }
        }
        if chcnt > 0 || !lines.is_empty() {
            out.push(b'\n');
        }
        return out;
    }

    let numrows = lines.len().div_ceil(numcols);
    for row in 0..numrows {
        let mut chcnt = 0usize;
        let mut base = row;
        let mut endcol = maxlength;
        for _col in 0..numcols {
            out.extend_from_slice(&lines[base]);
            chcnt += widths[base];
            base += numrows;
            if base >= lines.len() {
                break;
            }
            if use_spaces {
                while chcnt < endcol {
                    out.push(b' ');
                    chcnt += 1;
                }
            } else {
                loop {
                    let next_tab = column_next_tab_stop(chcnt as u32) as usize;
                    if next_tab > endcol {
                        break;
                    }
                    out.push(b'\t');
                    chcnt = next_tab;
                }
            }
            endcol += maxlength;
        }
        out.push(b'\n');
    }
    out
}

fn sqrt_f64(num: f64) -> f64 {
    if num <= 0.0 {
        return 0.0;
    }
    let mut sq = num / 2.0;
    if sq == 0.0 {
        return 0.0;
    }
    for _ in 0..64 {
        let next = (num / sq + sq) / 2.0;
        if next == sq {
            break;
        }
        sq = next;
    }
    sq
}

fn find_col_by_spec(cols: &[TableCol], order: &[usize], spec: &str) -> Result<Vec<usize>, String> {
    if spec == "-" {
        return Ok(order.iter().copied().filter(|&idx| cols[idx].name.is_none()).collect());
    }
    if spec == "-1" {
        if let Some(&last_vis) = order.iter().rfind(|&&idx| !cols[idx].hidden) {
            return Ok(vec![last_vis]);
        }
        return Err(format!("undefined column name '{spec}'"));
    }
    if spec.bytes().all(|b| b.is_ascii_digit()) {
        if let Ok(n) = spec.parse::<usize>() {
            if n >= 1 && n - 1 < cols.len() {
                return Ok(vec![n - 1]);
            }
        }
        return Err(format!("undefined column name '{spec}'"));
    }
    if let Some((a, b)) = spec.split_once('-') {
        if !a.is_empty() && !b.is_empty() {
            if let (Ok(low), Ok(up)) = (a.parse::<isize>(), b.parse::<isize>()) {
                if low <= up {
                    let mut out = Vec::new();
                    for n in low..=up {
                        if n < 0 {
                            let target = (-n - 1) as usize;
                            if let Some(&vis) = order.iter().filter(|&&idx| !cols[idx].hidden).rev().nth(target) {
                                out.push(vis);
                            }
                        } else if n >= 1 && (n as usize) - 1 < cols.len() {
                            out.push((n as usize) - 1);
                        }
                    }
                    return Ok(out);
                }
            }
        } else if a.is_empty() && b.bytes().all(|c| c.is_ascii_digit()) {
            // Negative index like "-2"
            if let Ok(neg) = b.parse::<usize>() {
                if neg >= 1 {
                    if let Some(&vis) = order.iter().filter(|&&idx| !cols[idx].hidden).rev().nth(neg - 1) {
                        return Ok(vec![vis]);
                    }
                }
            }
            return Err(format!("undefined column name '{spec}'"));
        }
    }
    for &idx in order {
        if let Some(ref nm) = cols[idx].name {
            if nm.eq_ignore_ascii_case(spec.as_bytes()) {
                return Ok(vec![idx]);
            }
        }
    }
    Err(format!("undefined column name '{spec}'"))
}

fn parse_col_properties(col: &mut TableCol, opts: &str) {
    for part in opts.split(',') {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        if let Some((k, v)) = p.split_once('=') {
            match k.trim() {
                "name" => col.name = Some(v.as_bytes().to_vec()),
                "width" => {
                    if let Ok(w) = v.trim().parse::<f64>() {
                        col.width_hint = w;
                    }
                }
                "json" => match v.trim() {
                    "number" => col.json_type = JsonColType::Number,
                    "float" => col.json_type = JsonColType::Float,
                    "boolean" => col.json_type = JsonColType::Bool,
                    _ => col.json_type = JsonColType::Str,
                },
                _ => {}
            }
        } else {
            match p {
                "strictwidth" => col.strict_width = true,
                "trunc" => col.trunc = true,
                "right" => col.right = true,
                "wrap" => col.wrap = true,
                "hide" | "hidden" => col.hidden = true,
                "noextreme" | "noextremes" => col.no_extremes = true,
                "wrapnl" => col.wrap = true,
                _ => {}
            }
        }
    }
}

fn split_wrap_sep<'a>(data: &'a [u8], sep: &[u8]) -> Vec<&'a [u8]> {
    if sep.is_empty() {
        return vec![data];
    }
    let mut chunks = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    while i + sep.len() <= data.len() {
        if &data[i..i + sep.len()] == sep {
            chunks.push(&data[start..i]);
            i += sep.len();
            start = i;
        } else {
            i += 1;
        }
    }
    chunks.push(&data[start..]);
    chunks
}

fn scols_calculate(
    cols: &mut [TableCol],
    order: &[usize],
    rows: &[Vec<Vec<u8>>],
    tree_prefixes: Option<&[Vec<u8>]>,
    wrap_sep: Option<&[u8]>,
    no_headings: bool,
    maxout: bool,
    termwidth: Option<usize>,
    colsepsz: usize,
    utf8: bool,
) {
    let (is_term, outwidth) = match termwidth {
        Some(0) => (false, 0),
        Some(w) => (true, w),
        None => (true, 80),
    };

    let visible_indices: Vec<usize> = order.iter().copied().filter(|&i| !cols[i].hidden).collect();
    if visible_indices.is_empty() {
        return;
    }
    let last_vis = *visible_indices.last().unwrap();

    let mut total_width = 0usize;
    let mut width_min_total = 0usize;

    for (pos_in_vis, &ci) in visible_indices.iter().enumerate() {
        let is_last = pos_in_vis + 1 == visible_indices.len();
        let col = &mut cols[ci];
        col.width = 0;
        col.width_min = 0;
        col.width_max = 0;
        col.width_avg = 0.0;
        col.width_dev = 0.0;
        col.width_treeart = 0;

        if col.width_hint < 1.0 && col.width_hint > 0.0 && maxout && is_term {
            col.width_min = (col.width_hint * (outwidth as f64)) as usize;
            if col.width_min > 0 && !is_last {
                col.width_min -= 1;
            }
        }

        let mut no_header = true;
        if !no_headings {
            if let Some(ref nm) = col.name {
                no_header = false;
                let w = ansi_display_width(nm, utf8);
                col.width_min = col.width_min.max(w);
            }
        }
        if col.width_min == 0 {
            col.width_min = 1;
        }

        let mut cell_widths = Vec::with_capacity(rows.len());
        let mut sum_w = 0usize;
        for (ri, row) in rows.iter().enumerate() {
            let cell = row.get(col.seqnum).map(|v| v.as_slice()).unwrap_or(b"");
            let mut cw = if col.custom_wrap {
                if let Some(wsep) = wrap_sep {
                    split_wrap_sep(cell, wsep)
                        .into_iter()
                        .map(|ch| ansi_display_width(ch, utf8))
                        .max()
                        .unwrap_or(0)
                } else {
                    ansi_display_width(cell, utf8)
                }
            } else {
                ansi_display_width(cell, utf8)
            };
            if col.tree {
                if let Some(tps) = tree_prefixes {
                    let tw = tps.get(ri).map(|p| ansi_display_width(p, utf8)).unwrap_or(0);
                    col.width_treeart = col.width_treeart.max(tw);
                    cw += tw;
                }
            }
            col.width_max = col.width_max.max(cw);
            sum_w += cw;
            cell_widths.push(cw);
        }

        let n = cell_widths.len();
        if n > 0 {
            col.width_avg = (sum_w as f64) / (n as f64);
        }
        if n > 1 {
            let mut sq = 0.0f64;
            for cw in cell_widths {
                let d = (cw as f64) - col.width_avg;
                sq += d * d;
            }
            col.width_dev = sqrt_f64(sq / ((n - 1) as f64));
        }

        col.width = col.width_max;
        if col.width <= col.width_min && !col.strict_width {
            col.width = col.width_min;
        } else if col.width_hint >= 1.0
            && col.width < (col.width_hint as usize)
            && col.width_min < (col.width_hint as usize)
        {
            col.width = col.width_hint as usize;
        }

        if col.width_max == 0 && no_header && col.width_min == 1 && col.width <= 1 {
            col.width = 0;
            col.width_min = 0;
        }

        total_width += col.width + if is_last { 0 } else { colsepsz };
        width_min_total += col.width_min + if is_last { 0 } else { colsepsz };
    }

    if !is_term {
        return;
    }

    if width_min_total > outwidth && maxout {
        for &ci in &visible_indices {
            if width_min_total <= outwidth {
                break;
            }
            width_min_total -= 1;
            cols[ci].width_min = cols[ci].width_min.saturating_sub(1);
        }
    }

    // Reduce columns if total_width > outwidth (libsmartcols sort by deviation + stages 0..=6)
    if total_width > outwidth {
        let mut by_dev = visible_indices.clone();
        by_dev.sort_by(|&a, &b| {
            let xa = cols[a].width_avg + 3.0 * cols[a].width_dev;
            let xb = cols[b].width_avg + 3.0 * cols[b].width_dev;
            xa.partial_cmp(&xb)
                .unwrap_or(core::cmp::Ordering::Equal)
                .then_with(|| cols[a].seqnum.cmp(&cols[b].seqnum))
        });

        let mut stage = 0usize;
        while total_width > outwidth && stage <= 6 {
            let org_total = total_width;
            for (nth, &ci) in by_dev.iter().rev().enumerate() {
                if total_width <= outwidth {
                    break;
                }
                let col = &mut cols[ci];
                if col.hidden || col.width == col.width_min || col.width == 0 {
                    continue;
                }
                if col.tree && total_width <= col.width_treeart {
                    continue;
                }
                let wanted = total_width - outwidth;
                let is_trunc = col.trunc || (col.wrap && !col.custom_wrap);
                let old_w = col.width;

                let reduce_to_68 = |c: &mut TableCol, w_wanted: usize| {
                    if c.width_dev < 1.0 {
                        return;
                    }
                    let mut new_w = (c.width_avg + c.width_dev) as usize;
                    if new_w < c.width_min {
                        new_w = c.width_min;
                    } else if new_w > c.width_max {
                        new_w = c.width_max;
                    }
                    if new_w >= c.width {
                        return;
                    }
                    if c.width - new_w > w_wanted {
                        c.width -= w_wanted;
                    } else {
                        c.width = new_w;
                    }
                };

                match stage {
                    0 => {
                        if (is_trunc || col.no_extremes) && nth == 0 {
                            reduce_to_68(col, wanted);
                        }
                    }
                    1 => {
                        if (is_trunc || col.no_extremes)
                            && col.width_dev >= col.width_avg / 2.0
                            && col.no_extremes
                        {
                            reduce_to_68(col, wanted);
                        } else if col.no_extremes && col.width_dev >= col.width_avg / 2.0 {
                            reduce_to_68(col, wanted);
                        }
                    }
                    2 => {
                        if col.no_extremes {
                            reduce_to_68(col, wanted);
                        }
                    }
                    3 => {
                        if is_trunc
                            && col.width_hint > 0.0
                            && col.width_hint < 1.0
                            && col.width >= (col.width_hint * (outwidth as f64)) as usize
                            && col.width_dev >= col.width_avg / 2.0
                        {
                            reduce_to_68(col, wanted);
                        }
                    }
                    4 => {
                        if is_trunc
                            && col.width_hint > 0.0
                            && col.width_hint < 1.0
                            && col.width >= (col.width_hint * (outwidth as f64)) as usize
                        {
                            reduce_to_68(col, wanted);
                        }
                    }
                    5 => {
                        if (is_trunc || col.no_extremes) && col.width_dev >= col.width_avg / 2.2 {
                            let step = if nth == 0 { wanted.min(3) } else { 1 }.min(col.width);
                            col.width = (col.width - step).max(col.width_min);
                        }
                    }
                    6 => {
                        if is_trunc || col.no_extremes {
                            let step = if nth == 0 { wanted.min(3) } else { 1 }.min(col.width);
                            col.width = (col.width - step).max(col.width_min);
                        }
                    }
                    _ => {}
                }

                if col.width == 0 {
                    col.hidden = true;
                }
                total_width -= old_w - col.width;
            }
            if org_total == total_width {
                stage += 1;
            }
        }
    }

    // Enlarge columns if total_width < outwidth (calculate.c lines 558-645)
    if total_width < outwidth {
        for &ci in visible_indices.iter().rev() {
            let col = &mut cols[ci];
            if !col.no_extremes || col.hidden || (col.width_min == 0 && col.width == 0) || col.width >= col.width_max {
                continue;
            }
            let mut add = outwidth - total_width;
            if col.width_max > 0 && col.width + add > col.width_max {
                add = col.width_max - col.width;
            }
            if add > 0 {
                col.width += add;
                total_width += add;
                if total_width == outwidth {
                    break;
                }
            }
        }

        while total_width < outwidth {
            let mut changed = false;
            for &ci in visible_indices.iter().rev() {
                let col = &mut cols[ci];
                if col.hidden || col.width_hint < 1.0 || col.width >= (col.width_hint as usize) {
                    continue;
                }
                col.width += 1;
                total_width += 1;
                changed = true;
                if total_width == outwidth {
                    break;
                }
            }
            if !changed {
                break;
            }
        }

        if total_width < outwidth && maxout {
            loop {
                let mut any = false;
                for &ci in visible_indices.iter().rev() {
                    if cols[ci].hidden {
                        continue;
                    }
                    cols[ci].width += 1;
                    total_width += 1;
                    any = true;
                    if total_width == outwidth {
                        break;
                    }
                }
                if !any || total_width >= outwidth {
                    break;
                }
            }
        } else if total_width < outwidth && !cols[last_vis].right {
            cols[last_vis].width += outwidth - total_width;
        }
    }
}

fn build_tree_rows(
    rows: &[Vec<Vec<u8>>],
    id_seq: usize,
    parent_seq: usize,
    utf8: bool,
) -> (Vec<usize>, Vec<Vec<u8>>) {
    let n = rows.len();
    let mut children: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut has_parent = vec![false; n];

    for i in 0..n {
        let id = rows[i].get(id_seq).map(|v| v.as_slice()).unwrap_or(b"");
        if id.is_empty() {
            continue;
        }
        for j in 0..n {
            if i == j {
                continue;
            }
            let par = rows[j].get(parent_seq).map(|v| v.as_slice()).unwrap_or(b"");
            if !par.is_empty() && par == id && !has_parent[j] {
                children[i].push(j);
                has_parent[j] = true;
            }
        }
    }

    let mut out_order = Vec::with_capacity(n);
    let mut prefixes: Vec<Vec<u8>> = Vec::with_capacity(n);

    fn dfs(
        node: usize,
        depth: usize,
        is_last: bool,
        ancestor_cont: &[bool],
        children: &[Vec<usize>],
        visited: &mut [bool],
        out_order: &mut Vec<usize>,
        prefixes: &mut Vec<Vec<u8>>,
        utf8: bool,
    ) {
        if visited[node] {
            return;
        }
        visited[node] = true;
        out_order.push(node);

        let mut pfx = Vec::new();
        if depth > 0 {
            for &cont in ancestor_cont {
                if cont {
                    pfx.extend_from_slice(if utf8 { "│ ".as_bytes() } else { b"| " });
                } else {
                    pfx.extend_from_slice(b"  ");
                }
            }
            if is_last {
                pfx.extend_from_slice(if utf8 { "└─".as_bytes() } else { b"`-" });
            } else {
                pfx.extend_from_slice(if utf8 { "├─".as_bytes() } else { b"|-" });
            }
        }
        prefixes.push(pfx);

        let kids = &children[node];
        let mut next_anc = ancestor_cont.to_vec();
        if depth > 0 {
            next_anc.push(!is_last);
        }
        for (idx, &kid) in kids.iter().enumerate() {
            dfs(
                kid,
                depth + 1,
                idx + 1 == kids.len(),
                &next_anc,
                children,
                visited,
                out_order,
                prefixes,
                utf8,
            );
        }
    }

    let mut visited = vec![false; n];
    for i in 0..n {
        if !has_parent[i] && !visited[i] {
            dfs(i, 0, true, &[], &children, &mut visited, &mut out_order, &mut prefixes, utf8);
        }
    }
    for i in 0..n {
        if !visited[i] {
            dfs(i, 0, true, &[], &children, &mut visited, &mut out_order, &mut prefixes, utf8);
        }
    }

    (out_order, prefixes)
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

    let locale = current_locale(sys);
    let utf8 = locale == LocaleKind::Utf8;
    let parsed = match parse_getopt_long(
        program_name,
        args,
        &specs,
        GetoptMode::Permute,
        is_posixly_correct(sys),
        locale,
    ) {
        Ok(p) => p,
        Err(e) => {
            emit_stderr(sys, &e.stderr);
            return 1;
        }
    };

    let mut mode = ColMode::FillCols;
    let mut termwidth: Option<usize> = None;
    let mut use_spaces = false;
    let mut mincolsep: usize = 0;
    let mut in_seps: Vec<u8> = b" \t".to_vec();
    let mut greedy = true;
    let mut out_sep: Vec<u8> = b"  ".to_vec();
    let mut wrap_sep: Option<Vec<u8>> = None;
    let mut keep_empty = false;
    let mut json = false;
    let mut no_headings = false;
    let mut maxout = false;
    let mut header_repeat = false;
    let mut header_as_cols = false;
    let mut tab_columns: Vec<Vec<u8>> = Vec::new();
    let mut col_names: Vec<Vec<u8>> = Vec::new();
    let mut col_limit: usize = 0;
    let mut table_name: Option<Vec<u8>> = None;
    let mut tab_order: Option<Vec<u8>> = None;
    let mut tab_hide: Option<Vec<u8>> = None;
    let mut tab_right: Option<Vec<u8>> = None;
    let mut tab_trunc: Option<Vec<u8>> = None;
    let mut tab_noextrem: Option<Vec<u8>> = None;
    let mut tab_wrap: Option<Vec<u8>> = None;
    let mut tree_col: Option<Vec<u8>> = None;
    let mut tree_id: Option<Vec<u8>> = None;
    let mut tree_parent: Option<Vec<u8>> = None;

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
                    mode = ColMode::FillRows;
                } else if v == b'c' as i32 {
                    let raw_c = arg.as_deref().unwrap_or(b"");
                    if raw_c == b"unlimited" {
                        termwidth = Some(0);
                    } else {
                        match parse_ul_u64_or_err(program_name, raw_c, b"invalid columns argument") {
                            Ok(n) => termwidth = Some(n as usize),
                            Err(m) => {
                                emit_stderr(sys, &m);
                                return 1;
                            }
                        }
                    }
                } else if v == b'S' as i32 {
                    match parse_ul_u64_or_err(program_name, arg.as_deref().unwrap_or(b""), b"invalid spaces argument") {
                        Ok(n) => {
                            use_spaces = true;
                            mincolsep = n as usize;
                        }
                        Err(m) => {
                            emit_stderr(sys, &m);
                            return 1;
                        }
                    }
                } else if v == b's' as i32 {
                    in_seps = arg.unwrap_or_default().to_vec();
                    greedy = false;
                } else if v == b'o' as i32 {
                    out_sep = arg.unwrap_or_default().to_vec();
                } else if v == b'L' as i32 {
                    keep_empty = true;
                } else if v == b'J' as i32 {
                    json = true;
                    mode = ColMode::Table;
                } else if v == b'd' as i32 {
                    no_headings = true;
                } else if v == b'm' as i32 {
                    maxout = true;
                } else if v == b'e' as i32 {
                    header_repeat = true;
                } else if v == b'K' as i32 {
                    header_as_cols = true;
                    mode = ColMode::Table;
                } else if v == b'n' as i32 {
                    table_name = Some(arg.unwrap_or_default().to_vec());
                } else if v == b'C' as i32 {
                    if let Some(a) = arg {
                        tab_columns.push(a.to_vec());
                    }
                } else if v == b'N' as i32 {
                    col_names = arg
                        .as_deref()
                        .unwrap_or(b"")
                        .split(|&b| b == b',')
                        .map(|s| s.to_vec())
                        .collect();
                } else if v == b'l' as i32 {
                    match parse_ul_s32_or_err(program_name, arg.as_deref().unwrap_or(b""), b"invalid columns limit argument") {
                        Ok(n) if n > 0 => col_limit = n as usize,
                        Ok(_) => {
                            emit_stderr(sys, &format_ul_warnx(program_name, b"columns limit must be greater than zero"));
                            return 1;
                        }
                        Err(m) => {
                            emit_stderr(sys, &m);
                            return 1;
                        }
                    }
                } else if v == b'O' as i32 {
                    tab_order = arg.as_deref().map(|x| x.to_vec());
                } else if v == b'H' as i32 {
                    tab_hide = arg.as_deref().map(|x| x.to_vec());
                } else if v == b'R' as i32 {
                    tab_right = arg.as_deref().map(|x| x.to_vec());
                } else if v == b'T' as i32 {
                    tab_trunc = arg.as_deref().map(|x| x.to_vec());
                } else if v == b'E' as i32 {
                    tab_noextrem = arg.as_deref().map(|x| x.to_vec());
                } else if v == b'W' as i32 {
                    tab_wrap = arg.as_deref().map(|x| x.to_vec());
                } else if v == OPT_WRAP_SEP {
                    wrap_sep = arg.as_deref().map(|x| x.to_vec());
                } else if v == b'r' as i32 {
                    tree_col = arg.as_deref().map(|x| x.to_vec());
                    mode = ColMode::Table;
                } else if v == b'i' as i32 {
                    tree_id = arg.as_deref().map(|x| x.to_vec());
                } else if v == b'p' as i32 {
                    tree_parent = arg.as_deref().map(|x| x.to_vec());
                }
            }
        }
    }

    if tree_col.is_some() && (tree_id.is_none() || tree_parent.is_none()) {
        emit_stderr(
            sys,
            &format_ul_warnx(program_name, b"options --tree-id and --tree-parent are required for tree formatting"),
        );
        return 1;
    }

    if mode != ColMode::Table
        && (tab_order.is_some()
            || table_name.is_some()
            || tab_wrap.is_some()
            || tab_hide.is_some()
            || tab_trunc.is_some()
            || tab_noextrem.is_some()
            || tab_right.is_some()
            || !col_names.is_empty()
            || !tab_columns.is_empty())
    {
        emit_stderr(sys, &format_ul_warnx(program_name, b"option --table required for all --table-*"));
        return 1;
    }

    if col_names.is_empty() && tab_columns.is_empty() && !header_as_cols && json {
        emit_stderr(
            sys,
            &format_ul_warnx(program_name, b"option --table-columns or --table-column required for --json"),
        );
        return 1;
    }

    let hide_unnamed = tab_hide
        .as_deref()
        .is_some_and(|h| h == b"-" || h.split(|&b| b == b',').any(|p| p == b"-"));

    let (input, mut had_err) = match read_inputs(program_name, &parsed.operands, sys) {
        Ok(res) => res,
        Err(rc) => return rc,
    };

    let effective_tw = termwidth.unwrap_or_else(|| {
        if sys.is_tty(1) {
            sys.tiocgwinsz_fd(1).map(|(_, c)| usize::from(c)).unwrap_or(80)
        } else {
            80
        }
    });

    let mut raw_lines: Vec<Vec<u8>> = Vec::new();
    if !input.is_empty() {
        let trimmed = input.strip_suffix(b"\n").unwrap_or(&input);
        for line in trimmed.split(|&b| b == b'\n') {
            let line = encode_invalid_multibyte(line, utf8);
            let is_blank = line.iter().all(|b| b.is_ascii_whitespace());
            if is_blank {
                if keep_empty {
                    raw_lines.push(Vec::new());
                }
                continue;
            }
            raw_lines.push(line);
        }
    }

    if raw_lines.is_empty() {
        return if had_err { 1 } else { 0 };
    }

    if mode != ColMode::Table {
        let max_len = raw_lines.iter().map(|l| ansi_display_width(l, utf8)).max().unwrap_or(0);
        if effective_tw > 0 && max_len >= effective_tw {
            mode = ColMode::Simple;
        }
    }

    let output = match mode {
        ColMode::Simple => {
            let mut out = Vec::new();
            for l in &raw_lines {
                out.extend_from_slice(l);
                out.push(b'\n');
            }
            out
        }
        ColMode::FillCols => render_columns(&raw_lines, effective_tw, false, use_spaces, mincolsep, utf8),
        ColMode::FillRows => render_columns(&raw_lines, effective_tw, true, use_spaces, mincolsep, utf8),
        ColMode::Table => {
            let mut line_iter = raw_lines.iter();
            if header_as_cols {
                if let Some(first) = line_iter.next() {
                    if first.is_empty() {
                        // empty line shouldn't be skipped here
                    } else {
                        col_names = split_fields(first, &in_seps, greedy, col_limit);
                    }
                }
            }

            let mut cols: Vec<TableCol> = Vec::new();
            if !tab_columns.is_empty() {
                for (i, raw_opt) in tab_columns.iter().enumerate() {
                    let mut c = TableCol::new(i);
                    let opt_str = core::str::from_utf8(raw_opt).unwrap_or("");
                    parse_col_properties(&mut c, opt_str);
                    cols.push(c);
                }
            } else if !col_names.is_empty() {
                for (i, nm) in col_names.iter().enumerate() {
                    let mut c = TableCol::new(i);
                    c.name = Some(nm.clone());
                    cols.push(c);
                }
            } else {
                no_headings = true;
            }

            let mut rows: Vec<Vec<Vec<u8>>> = Vec::new();
            for line in line_iter {
                if line.is_empty() {
                    rows.push(Vec::new());
                    continue;
                }
                let fields = split_fields(line, &in_seps, greedy, col_limit);
                while cols.len() < fields.len() {
                    let idx = cols.len();
                    if json && !hide_unnamed {
                        emit_stderr(
                            sys,
                            &format_ul_warnx(
                                program_name,
                                format!("line {}: for JSON the name of the column {} is required", rows.len() + 1, idx + 1)
                                    .as_bytes(),
                            ),
                        );
                        return 1;
                    }
                    let mut c = TableCol::new(idx);
                    if hide_unnamed {
                        c.hidden = true;
                    }
                    cols.push(c);
                }
                rows.push(fields);
            }

            if rows.is_empty() {
                return if had_err { 1 } else { 0 };
            }

            let mut order: Vec<usize> = (0..cols.len()).collect();

            let mut apply_list = |list_bytes: Option<&[u8]>, cols: &mut [TableCol], ord: &[usize], f: fn(&mut TableCol)| -> Result<(), i32> {
                let Some(lb) = list_bytes else { return Ok(()); };
                let s = core::str::from_utf8(lb).unwrap_or("");
                if s == "0" {
                    for c in cols.iter_mut() {
                        f(c);
                    }
                    return Ok(());
                }
                for part in s.split(',') {
                    match find_col_by_spec(cols, ord, part) {
                        Ok(idxs) => {
                            for ci in idxs {
                                f(&mut cols[ci]);
                            }
                        }
                        Err(msg) => {
                            emit_stderr(sys, &format_ul_warnx(program_name, msg.as_bytes()));
                            return Err(1);
                        }
                    }
                }
                Ok(())
            };

            if apply_list(tab_hide.as_deref(), &mut cols, &order, |c| c.hidden = true).is_err()
                || apply_list(tab_right.as_deref(), &mut cols, &order, |c| c.right = true).is_err()
                || apply_list(tab_trunc.as_deref(), &mut cols, &order, |c| c.trunc = true).is_err()
                || apply_list(tab_noextrem.as_deref(), &mut cols, &order, |c| c.no_extremes = true).is_err()
                || apply_list(tab_wrap.as_deref(), &mut cols, &order, |c| c.wrap = true).is_err()
            {
                return 1;
            }

            if wrap_sep.is_some() && tab_wrap.is_some() {
                for c in &mut cols {
                    if c.wrap {
                        c.custom_wrap = true;
                    }
                }
            }

            if tab_noextrem.is_none() {
                if let Some(&last_vis) = order.iter().rfind(|&&i| !cols[i].hidden) {
                    cols[last_vis].no_extremes = true;
                }
            }

            let mut tree_prefixes: Option<Vec<Vec<u8>>> = None;
            if let Some(ref tc) = tree_col {
                let tc_s = core::str::from_utf8(tc).unwrap_or("");
                let ti_s = core::str::from_utf8(tree_id.as_deref().unwrap_or(b"")).unwrap_or("");
                let tp_s = core::str::from_utf8(tree_parent.as_deref().unwrap_or(b"")).unwrap_or("");
                let Ok(tc_idx) = find_col_by_spec(&cols, &order, tc_s) else {
                    emit_stderr(sys, &format_ul_warnx(program_name, format!("undefined column name '{tc_s}'").as_bytes()));
                    return 1;
                };
                let Ok(ti_idx) = find_col_by_spec(&cols, &order, ti_s) else {
                    emit_stderr(sys, &format_ul_warnx(program_name, format!("undefined column name '{ti_s}'").as_bytes()));
                    return 1;
                };
                let Ok(tp_idx) = find_col_by_spec(&cols, &order, tp_s) else {
                    emit_stderr(sys, &format_ul_warnx(program_name, format!("undefined column name '{tp_s}'").as_bytes()));
                    return 1;
                };
                if let (Some(&tci), Some(&tii), Some(&tpi)) = (tc_idx.first(), ti_idx.first(), tp_idx.first()) {
                    cols[tci].tree = true;
                    let (new_row_order, pfxs) = build_tree_rows(&rows, cols[tii].seqnum, cols[tpi].seqnum, utf8);
                    let old_rows = core::mem::take(&mut rows);
                    for ridx in new_row_order {
                        rows.push(old_rows[ridx].clone());
                    }
                    tree_prefixes = Some(pfxs);
                }
            }

            if let Some(ref ord_bytes) = tab_order {
                let s = core::str::from_utf8(ord_bytes).unwrap_or("");
                let mut new_order = Vec::new();
                for part in s.split(',') {
                    match find_col_by_spec(&cols, &order, part) {
                        Ok(idxs) => {
                            for ci in idxs {
                                if !new_order.contains(&ci) {
                                    new_order.push(ci);
                                }
                            }
                        }
                        Err(msg) => {
                            emit_stderr(sys, &format_ul_warnx(program_name, msg.as_bytes()));
                            return 1;
                        }
                    }
                }
                for ci in order {
                    if !new_order.contains(&ci) {
                        new_order.push(ci);
                    }
                }
                order = new_order;
            }

            let visible_cols: Vec<usize> = order.iter().copied().filter(|&i| !cols[i].hidden).collect();

            if json {
                let json_fmt = match sys.env_var(b"LIBSMARTCOLS_JSON").as_deref() {
                    Some(b"lines") => JsonFmt::Lines,
                    Some(b"compact") => JsonFmt::Compact,
                    _ => JsonFmt::Pretty,
                };
                let tname = table_name.unwrap_or_else(|| b"table".to_vec());
                let mut out = Vec::new();
                match json_fmt {
                    JsonFmt::Lines => {}
                    JsonFmt::Compact => {
                        out.extend_from_slice(b"{");
                        json_escape_push(&mut out, &tname);
                        out.extend_from_slice(b":[\n");
                    }
                    JsonFmt::Pretty => {
                        out.extend_from_slice(b"{\n   ");
                        json_escape_push(&mut out, &tname);
                        out.extend_from_slice(b": [\n");
                    }
                }
                for (ridx, row) in rows.iter().enumerate() {
                    if json_fmt == JsonFmt::Pretty {
                        if ridx == 0 {
                            out.extend_from_slice(b"      {\n");
                        } else {
                            out.extend_from_slice(b"      },{\n");
                        }
                    } else if json_fmt == JsonFmt::Compact {
                        out.push(b'{');
                    } else {
                        out.push(b'{');
                    }
                    for (vi, &ci) in visible_cols.iter().enumerate() {
                        let col = &cols[ci];
                        let raw_name = col.name.as_deref().unwrap_or(b"");
                        let key: Vec<u8> = raw_name.iter().map(|b| b.to_ascii_lowercase()).collect();
                        let val_opt = row.get(col.seqnum).map(|v| v.as_slice());

                        match json_fmt {
                            JsonFmt::Pretty => {
                                if vi > 0 {
                                    out.extend_from_slice(b",\n");
                                }
                                out.extend_from_slice(b"         ");
                                json_escape_push(&mut out, &key);
                                out.extend_from_slice(b": ");
                            }
                            JsonFmt::Lines | JsonFmt::Compact => {
                                if vi > 0 {
                                    out.push(b',');
                                }
                                json_escape_push(&mut out, &key);
                                out.push(b':');
                            }
                        }

                        if let Some(val) = val_opt {
                            match col.json_type {
                                JsonColType::Number | JsonColType::Float | JsonColType::Bool => {
                                    if val.is_empty() {
                                        out.extend_from_slice(b"null");
                                    } else {
                                        out.extend_from_slice(val);
                                    }
                                }
                                JsonColType::Str => json_escape_push(&mut out, val),
                            }
                        } else {
                            out.extend_from_slice(b"null");
                        }
                    }
                    match json_fmt {
                        JsonFmt::Pretty => out.push(b'\n'),
                        JsonFmt::Lines => out.extend_from_slice(b"}\n"),
                        JsonFmt::Compact => {
                            out.push(b'}');
                            if ridx + 1 < rows.len() {
                                out.push(b',');
                            }
                            out.push(b'\n');
                        }
                    }
                }
                match json_fmt {
                    JsonFmt::Lines => {}
                    JsonFmt::Compact => out.extend_from_slice(b"]}\n"),
                    JsonFmt::Pretty => {
                        if !rows.is_empty() {
                            out.extend_from_slice(b"      }\n");
                        }
                        out.extend_from_slice(b"   ]\n}\n");
                    }
                }
                out
            } else {
                let effective_sep = if use_spaces {
                    vec![b' '; mincolsep]
                } else {
                    out_sep.clone()
                };
                let colsepsz = ansi_display_width(&effective_sep, utf8);

                scols_calculate(
                    &mut cols,
                    &order,
                    &rows,
                    tree_prefixes.as_deref(),
                    wrap_sep.as_deref(),
                    no_headings,
                    maxout,
                    termwidth,
                    colsepsz,
                    utf8,
                );

                // Note scols_calculate may hide zero-width columns
                let vis: Vec<usize> = order.iter().copied().filter(|&i| !cols[i].hidden).collect();
                let mut out = Vec::new();
                if vis.is_empty() {
                    return 0;
                }

                let emit_header = |out: &mut Vec<u8>| {
                    if no_headings || !cols.iter().any(|c| c.name.as_ref().is_some_and(|n| !n.is_empty())) {
                        return;
                    }
                    for (vi, &ci) in vis.iter().enumerate() {
                        if vi > 0 {
                            out.extend_from_slice(&effective_sep);
                        }
                        let is_last = vi + 1 == vis.len();
                        let col = &cols[ci];
                        let name = col.name.as_deref().unwrap_or(b"");
                        let vw = ansi_display_width(name, utf8);
                        if col.right {
                            for _ in vw..col.width {
                                out.push(b' ');
                            }
                            out.extend_from_slice(name);
                        } else {
                            out.extend_from_slice(name);
                            if !is_last || maxout || col.strict_width {
                                for _ in vw..col.width {
                                    out.push(b' ');
                                }
                            }
                        }
                    }
                    out.push(b'\n');
                };

                emit_header(&mut out);

                let page_lines = if header_repeat && effective_tw > 0 { 24 } else { usize::MAX };
                for (ri, row) in rows.iter().enumerate() {
                    if header_repeat && ri > 0 && ri % page_lines == 0 {
                        emit_header(&mut out);
                    }
                    // Build per-column chunks for wrapped cells
                    let mut col_chunks: Vec<Vec<Vec<u8>>> = Vec::with_capacity(vis.len());
                    let mut max_subrows = 1usize;
                    for &ci in &vis {
                        let col = &cols[ci];
                        let raw_cell = row.get(col.seqnum).map(|v| v.as_slice()).unwrap_or(b"");
                        let mut cell_buf = Vec::new();
                        if col.tree {
                            if let Some(ref pfxs) = tree_prefixes {
                                if let Some(p) = pfxs.get(ri) {
                                    cell_buf.extend_from_slice(p);
                                }
                            }
                        }
                        cell_buf.extend_from_slice(raw_cell);
                        let chunks = if col.wrap {
                            if col.custom_wrap {
                                if let Some(ref wsep) = wrap_sep {
                                    split_wrap_sep(&cell_buf, wsep)
                                        .into_iter()
                                        .map(|s| s.to_vec())
                                        .collect()
                                } else {
                                    vec![cell_buf]
                                }
                            } else {
                                wrap_to_width(&cell_buf, col.width, utf8)
                            }
                        } else if col.trunc {
                            vec![truncate_to_width(&cell_buf, col.width, utf8)]
                        } else {
                            vec![cell_buf]
                        };
                        max_subrows = max_subrows.max(chunks.len().max(1));
                        col_chunks.push(chunks);
                    }

                    for sr in 0..max_subrows {
                        for (vi, &ci) in vis.iter().enumerate() {
                            if vi > 0 {
                                out.extend_from_slice(&effective_sep);
                            }
                            let is_last = vi + 1 == vis.len();
                            let col = &cols[ci];
                            let cell = col_chunks[vi].get(sr).map(|v| v.as_slice()).unwrap_or(b"");
                            let vw = ansi_display_width(cell, utf8);
                            if col.right {
                                if !cell.is_empty() || !is_last || maxout || col.strict_width {
                                    for _ in vw..col.width {
                                        out.push(b' ');
                                    }
                                    out.extend_from_slice(cell);
                                }
                            } else {
                                out.extend_from_slice(cell);
                                if !is_last || maxout || col.strict_width {
                                    for _ in vw..col.width {
                                        out.push(b' ');
                                    }
                                }
                            }
                        }
                        out.push(b'\n');
                    }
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
