// SPDX-License-Identifier: GPL-3.0-or-later

//! Clean-room `#![no_std]` `xxd`, `tree`, `dos2unix`, and `unix2dos` utilities.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::diag::{format_error, short_program_name};
use rustbox_core::fnmatch_glob::fnmatch_opts;
use rustbox_sys::{FileKind, FileStat, Sys};

use crate::common::{emit_stderr, read_all_stdin, read_input_or_stdin, write_stdout_checked};

// ============================================================================
// 1. xxd — hex dump and reverse hex conversion
// ============================================================================

const XXD_HELP: &[u8] = b"Usage:\n       xxd [options] [infile [outfile]]\n\
       xxd -r [-s [-]offset] [-c cols] [-ps] [infile [outfile]]\n\
Options:\n\
    -a          toggle autoskip: A single '*' replaces nul-lines\n\
    -b          binary digit dump (incompatible with -ps,-i,-r)\n\
    -c cols     format <cols> octets per line (default 16; -i 12; -ps 30)\n\
    -e          little-endian dump\n\
    -g bytes    number of octets per group (default 2; 4 for -e)\n\
    -h          print this summary\n\
    -i          output in C include file style\n\
    -l len      stop after <len> octets\n\
    -n name     override array name for -i output\n\
    -o off      add <off> to displayed file position\n\
    -p, -ps     output in postscript plain hexdump style\n\
    -r          reverse operation: convert hexdump into binary\n\
    -s seek     start at <seek> bytes abs. (or +: rel.) infile offset\n\
    -u          use upper case hex letters\n\
    -v          show version\n";

const XXD_VERSION: &[u8] = b"xxd (rustbox) 2026\n";

fn parse_num_opt(b: &[u8]) -> Option<isize> {
    let s = core::str::from_utf8(b).ok()?.trim();
    if let Some(neg) = s.strip_prefix('-') {
        return parse_num_opt(neg.as_bytes()).map(|v| -v);
    }
    let s = s.strip_prefix('+').unwrap_or(s);
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        isize::from_str_radix(hex, 16).ok()
    } else {
        s.parse::<isize>().ok()
    }
}

fn write_dest_file(sys: &mut dyn Sys, path: &[u8], data: &[u8]) -> Result<(), i32> {
    let fd = sys.open_create_mode(path, 0o644, true, false)?;
    let mut off = 0usize;
    while off < data.len() {
        let n = sys.write_fd_partial(fd, &data[off..])?;
        if n == 0 {
            let _ = sys.close_fd(fd);
            return Err(5);
        }
        off += n;
    }
    sys.close_fd(fd)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn xxd_reverse(raw: &[u8], plain: bool, cols_opt: Option<usize>) -> Vec<u8> {
    let mut out = Vec::new();
    if plain {
        let mut hi: Option<u8> = None;
        for &b in raw {
            if let Some(nib) = hex_nibble(b) {
                if let Some(h) = hi {
                    out.push((h << 4) | nib);
                    hi = None;
                } else {
                    hi = Some(nib);
                }
            }
        }
        return out;
    }

    let max_bytes_per_line = cols_opt.unwrap_or(16).clamp(1, 256);
    for line in raw.split(|&b| b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let trimmed = line.trim_ascii_start();
        if trimmed.is_empty() || trimmed == b"*" {
            continue;
        }
        let body = if let Some(colon) = line.iter().position(|&b| b == b':') {
            if line[..colon].iter().all(|c| hex_nibble(*c).is_some() || *c == b' ') {
                &line[colon + 1..]
            } else {
                line
            }
        } else {
            line
        };

        let mut line_bytes = Vec::new();
        let mut i = 0usize;
        let mut space_run = 0usize;
        while i < body.len() && line_bytes.len() < max_bytes_per_line {
            let c = body[i];
            if c == b' ' || c == b'\t' {
                space_run += 1;
                if space_run >= 2 && !line_bytes.is_empty() {
                    break;
                }
                i += 1;
                continue;
            }
            space_run = 0;
            if let (Some(h), Some(l)) = (
                hex_nibble(c),
                body.get(i + 1).copied().and_then(hex_nibble),
            ) {
                line_bytes.push((h << 4) | l);
                i += 2;
            } else {
                break;
            }
        }
        out.extend_from_slice(&line_bytes);
    }
    out
}

pub fn run_xxd(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut autoskip = false;
    let mut bits = false;
    let mut plain = false;
    let mut reverse = false;
    let mut c_include = false;
    let mut upper = false;
    let mut little_endian = false;
    let mut cols: Option<usize> = None;
    let mut group: Option<usize> = None;
    let mut max_len: Option<usize> = None;
    let mut seek_off: isize = 0;
    let mut display_off: usize = 0;
    let mut inc_name: Option<Vec<u8>> = None;
    let mut files: Vec<&[u8]> = Vec::new();

    let mut i = 0usize;
    let mut end_opts = false;
    while i < args.len() {
        let a = args[i];
        if end_opts || !a.starts_with(b"-") || a == b"-" {
            files.push(a);
            i += 1;
            continue;
        }
        if a == b"--" {
            end_opts = true;
            i += 1;
            continue;
        }
        if matches!(a, b"-h" | b"--help") {
            return write_stdout_checked(sys, program_name, XXD_HELP, 1).err().unwrap_or(0);
        }
        if matches!(a, b"-v" | b"--version") {
            return write_stdout_checked(sys, program_name, XXD_VERSION, 1).err().unwrap_or(0);
        }
        if matches!(a, b"-ps" | b"-postscript" | b"-plain") {
            plain = true;
            i += 1;
            continue;
        }
        if a == b"-revert" {
            reverse = true;
            i += 1;
            continue;
        }
        if a == b"-autoskip" {
            autoskip = true;
            i += 1;
            continue;
        }
        if a == b"-bits" {
            bits = true;
            i += 1;
            continue;
        }
        if a == b"-include" {
            c_include = true;
            i += 1;
            continue;
        }

        let mut j = 1usize;
        while j < a.len() {
            match a[j] {
                b'a' => autoskip = true,
                b'b' => bits = true,
                b'p' => plain = true,
                b'r' => reverse = true,
                b'i' => c_include = true,
                b'u' => upper = true,
                b'e' => little_endian = true,
                b'h' => return write_stdout_checked(sys, program_name, XXD_HELP, 1).err().unwrap_or(0),
                b'v' => return write_stdout_checked(sys, program_name, XXD_VERSION, 1).err().unwrap_or(0),
                b'c' | b'g' | b'l' | b's' | b'o' | b'n' => {
                    let opt = a[j];
                    let v = if j + 1 < a.len() {
                        let rest = &a[j + 1..];
                        j = a.len();
                        rest
                    } else if i + 1 < args.len() {
                        i += 1;
                        j = a.len();
                        args[i]
                    } else {
                        emit_stderr(sys, &format_error(program_name, None, b"option requires an argument"));
                        return 1;
                    };
                    match opt {
                        b'n' => inc_name = Some(v.to_vec()),
                        b'c' => match parse_num_opt(v).filter(|&n| n >= 0) {
                            Some(n) => cols = Some((n as usize).clamp(1, 256)),
                            None => return 1,
                        },
                        b'g' => match parse_num_opt(v).filter(|&n| n >= 0) {
                            Some(n) => group = Some((n as usize).clamp(1, 64)),
                            None => return 1,
                        },
                        b'l' => match parse_num_opt(v).filter(|&n| n >= 0) {
                            Some(n) => max_len = Some(n as usize),
                            None => return 1,
                        },
                        b's' => match parse_num_opt(v) {
                            Some(n) => seek_off = n,
                            None => return 1,
                        },
                        b'o' => match parse_num_opt(v).filter(|&n| n >= 0) {
                            Some(n) => display_off = n as usize,
                            None => return 1,
                        },
                        _ => {}
                    }
                    continue;
                }
                _ => {
                    emit_stderr(sys, &format_error(program_name, None, a));
                    return 1;
                }
            }
            j += 1;
        }
        i += 1;
    }

    let in_path = files.first().copied().unwrap_or(b"-");
    let raw = match read_input_or_stdin(in_path, sys) {
        Ok(b) => b,
        Err(e) => {
            emit_stderr(sys, &format_error(program_name, Some(e), in_path));
            return 2;
        }
    };

    let result = if reverse {
        xxd_reverse(&raw, plain, cols)
    } else {
        let start = if seek_off >= 0 {
            (seek_off as usize).min(raw.len())
        } else {
            raw.len().saturating_sub((-seek_off) as usize)
        };
        let end = match max_len {
            Some(l) => start.saturating_add(l).min(raw.len()),
            None => raw.len(),
        };
        let slice = &raw[start..end];
        let mut out = String::new();
        let hex_digit = |n: u8| -> char {
            if n < 10 {
                (b'0' + n) as char
            } else if upper {
                (b'A' + n - 10) as char
            } else {
                (b'a' + n - 10) as char
            }
        };
        let push_hex = |dst: &mut String, b: u8| {
            dst.push(hex_digit(b >> 4));
            dst.push(hex_digit(b & 0xf));
        };

        if c_include {
            let cname: Vec<u8> = inc_name
                .unwrap_or_else(|| if in_path == b"-" { b"stdin".to_vec() } else { in_path.to_vec() })
                .into_iter()
                .map(|b| if b.is_ascii_alphanumeric() || b == b'_' { b } else { b'_' })
                .collect();
            let cname_s = String::from_utf8_lossy(&cname);
            let col_n = cols.unwrap_or(12);
            if in_path != b"-" || !cname_s.is_empty() {
                out.push_str(&format!("unsigned char {cname_s}[] = {{\n"));
            }
            for chunk in slice.chunks(col_n) {
                out.push_str("  ");
                for (idx, &b) in chunk.iter().enumerate() {
                    if idx > 0 {
                        out.push(' ');
                    }
                    out.push_str(if upper { "0X" } else { "0x" });
                    push_hex(&mut out, b);
                    out.push(',');
                }
                out.push('\n');
            }
            out.push_str(&format!("}};\nunsigned int {cname_s}_len = {};\n", slice.len()));
        } else if plain {
            let col_n = cols.unwrap_or(30);
            for chunk in slice.chunks(col_n) {
                for &b in chunk {
                    push_hex(&mut out, b);
                }
                out.push('\n');
            }
        } else {
            let col_n = cols.unwrap_or(if bits { 6 } else { 16 });
            let grp = group.unwrap_or(if bits { 1 } else if little_endian { 4 } else { 2 });
            let mut prev_zero = false;
            let mut printed_star = false;
            let total_chunks = slice.len().div_ceil(col_n);
            for (ci, chunk) in slice.chunks(col_n).enumerate() {
                let is_last = ci + 1 == total_chunks;
                let all_zero = chunk.len() == col_n && chunk.iter().all(|&b| b == 0);
                if autoskip && all_zero && !is_last {
                    if prev_zero {
                        if !printed_star {
                            out.push_str("*\n");
                            printed_star = true;
                        }
                        continue;
                    }
                    prev_zero = true;
                    printed_star = false;
                } else {
                    prev_zero = false;
                    printed_star = false;
                }

                let addr = start + display_off + ci * col_n;
                if upper {
                    out.push_str(&format!("{addr:08X}: "));
                } else {
                    out.push_str(&format!("{addr:08x}: "));
                }
                if bits {
                    for (bi, &b) in chunk.iter().enumerate() {
                        for bit in (0..8).rev() {
                            out.push(if ((b >> bit) & 1) != 0 { '1' } else { '0' });
                        }
                        if bi + 1 < col_n {
                            out.push(' ');
                        }
                    }
                    for bi in chunk.len()..col_n {
                        out.push_str("        ");
                        if bi + 1 < col_n {
                            out.push(' ');
                        }
                    }
                } else {
                    for pos in 0..col_n {
                        let byte_opt = if little_endian {
                            let grp_start = (pos / grp) * grp;
                            let in_grp = pos % grp;
                            let target = grp_start + (grp - 1 - in_grp);
                            chunk.get(target).copied()
                        } else {
                            chunk.get(pos).copied()
                        };
                        if let Some(b) = byte_opt {
                            push_hex(&mut out, b);
                        } else {
                            out.push_str("  ");
                        }
                        if (pos + 1) % grp == 0 {
                            out.push(' ');
                        }
                    }
                }
                if !bits && !col_n.is_multiple_of(grp) {
                    out.push(' ');
                }
                out.push(' ');
                for &b in chunk {
                    out.push(if (0x20..0x7f).contains(&b) { b as char } else { '.' });
                }
                out.push('\n');
            }
        }
        out.into_bytes()
    };

    if let Some(&out_path) = files.get(1) {
        if out_path != b"-" {
            if let Err(e) = write_dest_file(sys, out_path, &result) {
                emit_stderr(sys, &format_error(program_name, Some(e), out_path));
                return 3;
            }
            return 0;
        }
    }
    write_stdout_checked(sys, program_name, &result, 3).err().unwrap_or(0)
}

// ============================================================================
// 2. tree — recursive directory listing
// ============================================================================

const TREE_HELP: &[u8] = b"Usage: tree [-adfhilnpqrstuvxACDFJPU] [-L level] [-P pattern] [-I pattern]\n\
            [-o filename] [--dirsfirst] [--noreport] [--charset charset] [directory ...]\n\
List contents of directories in a tree-like format.\n\
\n\
  -a            All files are listed.\n\
  -d            List directories only.\n\
  -f            Print the full path prefix for each file.\n\
  -i            Don't print indentation lines.\n\
  -L level      Descend only level directories deep.\n\
  -P pattern    List only those files that match the pattern given.\n\
  -I pattern    Do not list files that match the given pattern.\n\
  -s            Print the size in bytes of each file.\n\
  -h            Print the size in a more human readable way.\n\
  -p            Print the protections for each file.\n\
  -F            Appends '/', '=', '*', '@', '|' or '>' as per ls -F.\n\
  -r            Reverse the sort order.\n\
  -t            Sort files by last modification time.\n\
  -U            Leave files unsorted.\n\
  --dirsfirst   List directories before files.\n\
  --noreport    Turn off file/directory count at end of tree listing.\n\
  -J            Print out an JSON representation of the tree.\n\
  -o filename   Output to file instead of stdout.\n\
  --charset=X   Use charset ASCII or UTF-8.\n\
  --help        Print usage and this help message and exit.\n\
  --version     Print version and exit.\n";

const TREE_VERSION: &[u8] = b"tree (rustbox) 2.1.3\n";

struct TreeOpts {
    all: bool,
    dirs_only: bool,
    full_path: bool,
    no_indent: bool,
    ascii: bool,
    show_size: bool,
    human_size: bool,
    show_perm: bool,
    classify: bool,
    reverse: bool,
    sort_mtime: bool,
    unsorted: bool,
    dirs_first: bool,
    no_report: bool,
    json: bool,
    max_depth: Option<usize>,
    include_pat: Option<Vec<u8>>,
    exclude_pat: Option<Vec<u8>>,
}

struct TreeEntry {
    name: Vec<u8>,
    full: Vec<u8>,
    is_dir: bool,
    is_sym: bool,
    sym_target: Option<Vec<u8>>,
    stat: FileStat,
}

fn human_bytes(n: i64) -> String {
    let v = n.max(0) as f64;
    const UNITS: [&str; 6] = ["", "K", "M", "G", "T", "P"];
    let mut u = 0usize;
    let mut val = v;
    while val >= 1024.0 && u + 1 < UNITS.len() {
        val /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{n:4}")
    } else if val < 10.0 {
        format!("{val:3.1}{}", UNITS[u])
    } else {
        format!("{val:3.0}{}", UNITS[u])
    }
}

fn format_mode_rwx(mode: u32) -> [u8; 10] {
    let mut b = [b'-'; 10];
    b[0] = match mode & 0o170000 {
        0o040000 => b'd',
        0o120000 => b'l',
        0o060000 => b'b',
        0o020000 => b'c',
        0o010000 => b'p',
        0o140000 => b's',
        _ => b'-',
    };
    for (idx, &(m, c)) in [
        (0o400, b'r'),
        (0o200, b'w'),
        (0o100, b'x'),
        (0o040, b'r'),
        (0o020, b'w'),
        (0o010, b'x'),
        (0o004, b'r'),
        (0o002, b'w'),
        (0o001, b'x'),
    ]
    .iter()
    .enumerate()
    {
        if (mode & m) != 0 {
            b[idx + 1] = c;
        }
    }
    b
}

fn tree_meta_prefix(opts: &TreeOpts, st: &FileStat) -> String {
    let mut tags = Vec::new();
    if opts.show_perm {
        tags.push(String::from_utf8_lossy(&format_mode_rwx(st.mode)).into_owned());
    }
    if opts.human_size {
        tags.push(human_bytes(st.size));
    } else if opts.show_size {
        tags.push(format!("{:11}", st.size));
    }
    if tags.is_empty() {
        String::new()
    } else {
        format!("[{}]  ", tags.join(" "))
    }
}

fn json_escape_str(s: &[u8]) -> String {
    let mut out = String::from("\"");
    for &b in s {
        match b {
            b'"' => out.push_str("\\\""),
            b'\\' => out.push_str("\\\\"),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            c if c < 0x20 => out.push_str(&format!("\\u{c:04x}")),
            c => out.push(c as char),
        }
    }
    out.push('"');
    out
}

#[allow(clippy::too_many_arguments)]
fn walk_tree(
    sys: &dyn Sys,
    opts: &TreeOpts,
    dir: &[u8],
    prefix: &str,
    depth: usize,
    dir_cnt: &mut usize,
    file_cnt: &mut usize,
    out: &mut String,
    json_children: Option<&mut String>,
) {
    if let Some(max_d) = opts.max_depth {
        if depth >= max_d {
            return;
        }
    }
    let Ok(raw_ents) = sys.read_dir(dir) else {
        return;
    };
    let mut ents: Vec<TreeEntry> = Vec::new();
    for (name, _) in raw_ents {
        if name == b"." || name == b".." {
            continue;
        }
        if !opts.all && name.starts_with(b".") {
            continue;
        }
        let mut full = dir.to_vec();
        if !full.ends_with(b"/") {
            full.push(b'/');
        }
        full.extend_from_slice(&name);
        let is_sym = sys.lstat_kind(&full) == Ok(FileKind::Symlink);
        let st = sys.stat(&full, false).unwrap_or_else(|_| {
            let mut fallback = FileStat::default();
            if is_sym {
                fallback.mode = 0o120777;
            }
            fallback
        });
        let is_dir = (st.mode & 0o170000) == 0o040000 || (!is_sym && sys.lstat_kind(&full) == Ok(FileKind::Dir));
        if opts.dirs_only && !is_dir {
            continue;
        }
        if let Some(ref exc) = opts.exclude_pat {
            if fnmatch_opts(exc, &name, false) {
                continue;
            }
        }
        if !is_dir {
            if let Some(ref inc) = opts.include_pat {
                if !fnmatch_opts(inc, &name, false) {
                    continue;
                }
            }
        }
        let sym_target = if is_sym { sys.readlink(&full).ok() } else { None };
        ents.push(TreeEntry {
            name,
            full,
            is_dir,
            is_sym,
            sym_target,
            stat: st,
        });
    }

    if !opts.unsorted {
        ents.sort_by(|a, b| {
            let df = if opts.dirs_first {
                b.is_dir.cmp(&a.is_dir)
            } else {
                core::cmp::Ordering::Equal
            };
            let base = if opts.sort_mtime {
                b.stat.mtime_sec.cmp(&a.stat.mtime_sec)
            } else {
                a.name.cmp(&b.name)
            };
            let ord = df.then(base).then(a.name.cmp(&b.name));
            if opts.reverse { ord.reverse() } else { ord }
        });
    }

    if let Some(jc) = json_children {
        jc.push('[');
        for (idx, ent) in ents.iter().enumerate() {
            if idx > 0 {
                jc.push(',');
            }
            if ent.is_dir {
                *dir_cnt += 1;
                let mut sub = String::new();
                walk_tree(sys, opts, &ent.full, prefix, depth + 1, dir_cnt, file_cnt, out, Some(&mut sub));
                jc.push_str(&format!(
                    "{{\"type\":\"directory\",\"name\":{},\"contents\":{sub}}}",
                    json_escape_str(&ent.name)
                ));
            } else {
                *file_cnt += 1;
                let kind = if ent.is_sym { "link" } else { "file" };
                jc.push_str(&format!(
                    "{{\"type\":\"{kind}\",\"name\":{}}}",
                    json_escape_str(&ent.name)
                ));
            }
        }
        jc.push(']');
        return;
    }

    let len = ents.len();
    for (idx, ent) in ents.iter().enumerate() {
        let is_last = idx + 1 == len;
        if !opts.no_indent {
            out.push_str(prefix);
            out.push_str(if opts.ascii {
                if is_last { "`-- " } else { "|-- " }
            } else if is_last {
                "└── "
            } else {
                "├── "
            });
        }
        out.push_str(&tree_meta_prefix(opts, &ent.stat));
        let disp = if opts.full_path { &ent.full } else { &ent.name };
        out.push_str(&String::from_utf8_lossy(disp));
        if opts.classify {
            if ent.is_dir {
                out.push('/');
            } else if ent.is_sym {
                out.push('@');
            } else if (ent.stat.mode & 0o111) != 0 {
                out.push('*');
            }
        }
        if let Some(ref target) = ent.sym_target {
            out.push_str(" -> ");
            out.push_str(&String::from_utf8_lossy(target));
        }
        out.push('\n');

        if ent.is_dir {
            *dir_cnt += 1;
            let mut next_pref = String::from(prefix);
            if !opts.no_indent {
                next_pref.push_str(if opts.ascii {
                    if is_last { "    " } else { "|   " }
                } else if is_last {
                    "    "
                } else {
                    "│   "
                });
            }
            walk_tree(sys, opts, &ent.full, &next_pref, depth + 1, dir_cnt, file_cnt, out, None);
        } else {
            *file_cnt += 1;
        }
    }
}

pub fn run_tree(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut opts = TreeOpts {
        all: false,
        dirs_only: false,
        full_path: false,
        no_indent: false,
        ascii: false,
        show_size: false,
        human_size: false,
        show_perm: false,
        classify: false,
        reverse: false,
        sort_mtime: false,
        unsorted: false,
        dirs_first: false,
        no_report: false,
        json: false,
        max_depth: None,
        include_pat: None,
        exclude_pat: None,
    };
    let mut out_file: Option<&[u8]> = None;
    let mut dirs: Vec<&[u8]> = Vec::new();
    let mut i = 0usize;
    let mut end_opts = false;

    while i < args.len() {
        let a = args[i];
        if end_opts || !a.starts_with(b"-") || a == b"-" {
            dirs.push(a);
            i += 1;
            continue;
        }
        if a == b"--" {
            end_opts = true;
            i += 1;
            continue;
        }
        if a.starts_with(b"--") {
            let (name, val) = match a.iter().position(|&b| b == b'=') {
                Some(eq) => (&a[..eq], Some(&a[eq + 1..])),
                None => (a, None),
            };
            match name {
                b"--help" => return write_stdout_checked(sys, program_name, TREE_HELP, 1).err().unwrap_or(0),
                b"--version" => return write_stdout_checked(sys, program_name, TREE_VERSION, 1).err().unwrap_or(0),
                b"--dirsfirst" => opts.dirs_first = true,
                b"--noreport" => opts.no_report = true,
                b"--charset" => {
                    let v = match val {
                        Some(v) => v,
                        None if i + 1 < args.len() => {
                            i += 1;
                            args[i]
                        }
                        None => return 1,
                    };
                    opts.ascii = v.eq_ignore_ascii_case(b"ascii");
                }
                _ => {
                    emit_stderr(sys, &format_error(program_name, None, a));
                    return 1;
                }
            }
            i += 1;
            continue;
        }

        let mut j = 1usize;
        while j < a.len() {
            match a[j] {
                b'a' => opts.all = true,
                b'd' => opts.dirs_only = true,
                b'f' => opts.full_path = true,
                b'i' => opts.no_indent = true,
                b'A' => opts.ascii = false,
                b's' => opts.show_size = true,
                b'h' => opts.human_size = true,
                b'p' => opts.show_perm = true,
                b'F' => opts.classify = true,
                b'r' => opts.reverse = true,
                b't' => opts.sort_mtime = true,
                b'U' => opts.unsorted = true,
                b'J' => opts.json = true,
                b'n' | b'C' | b'q' | b'N' | b'Q' | b'D' | b'u' | b'g' | b'x' => {}
                b'L' | b'P' | b'I' | b'o' => {
                    let opt = a[j];
                    let v = if j + 1 < a.len() {
                        let r = &a[j + 1..];
                        j = a.len();
                        r
                    } else if i + 1 < args.len() {
                        i += 1;
                        j = a.len();
                        args[i]
                    } else {
                        return 1;
                    };
                    match opt {
                        b'L' => match core::str::from_utf8(v).ok().and_then(|s| s.parse::<usize>().ok()) {
                            Some(n) if n > 0 => opts.max_depth = Some(n),
                            _ => return 1,
                        },
                        b'P' => opts.include_pat = Some(v.to_vec()),
                        b'I' => opts.exclude_pat = Some(v.to_vec()),
                        b'o' => out_file = Some(v),
                        _ => {}
                    }
                    continue;
                }
                _ => {
                    emit_stderr(sys, &format_error(program_name, None, a));
                    return 1;
                }
            }
            j += 1;
        }
        i += 1;
    }

    if dirs.is_empty() {
        dirs.push(b".");
    }

    let mut dir_cnt = 0usize;
    let mut file_cnt = 0usize;
    let mut out = String::new();

    if opts.json {
        out.push('[');
        for (idx, d) in dirs.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            let mut jc = String::new();
            walk_tree(sys, &opts, d, "", 0, &mut dir_cnt, &mut file_cnt, &mut out, Some(&mut jc));
            out.push_str(&format!(
                "{{\"type\":\"directory\",\"name\":{},\"contents\":{jc}}}",
                json_escape_str(d)
            ));
        }
        if !opts.no_report {
            out.push_str(&format!(
                ",{{\"type\":\"report\",\"directories\":{dir_cnt},\"files\":{file_cnt}}}"
            ));
        }
        out.push_str("]\n");
    } else {
        for d in dirs {
            out.push_str(&String::from_utf8_lossy(d));
            out.push('\n');
            walk_tree(sys, &opts, d, "", 0, &mut dir_cnt, &mut file_cnt, &mut out, None);
        }
        if !opts.no_report {
            let dir_word = if dir_cnt == 1 { "directory" } else { "directories" };
            if opts.dirs_only {
                out.push_str(&format!("\n{dir_cnt} {dir_word}\n"));
            } else {
                let file_word = if file_cnt == 1 { "file" } else { "files" };
                out.push_str(&format!("\n{dir_cnt} {dir_word}, {file_cnt} {file_word}\n"));
            }
        }
    }

    if let Some(of) = out_file {
        if let Err(e) = write_dest_file(sys, of, out.as_bytes()) {
            emit_stderr(sys, &format_error(program_name, Some(e), of));
            return 1;
        }
        return 0;
    }
    write_stdout_checked(sys, program_name, out.as_bytes(), 1).err().unwrap_or(0)
}

// ============================================================================
// 3. dos2unix / unix2dos — line ending conversion
// ============================================================================

const DOS2UNIX_HELP: &[u8] = b"Usage: dos2unix [options] [file ...] [-n infile outfile ...]\n\
Convert DOS/Mac line breaks to Unix line breaks (or vice versa for unix2dos).\n\
\n\
  -b, --keep-bom        keep Byte Order Mark\n\
  -r, --remove-bom      remove Byte Order Mark\n\
  -m, --add-bom         add UTF-8 Byte Order Mark\n\
  -c, --convmode MODE   conversion mode: ascii, 7bit, iso, mac\n\
  -f, --force           force conversion of binary files\n\
  -i, --info            display file line break information\n\
  -k, --keepdate        keep output file date\n\
  -n, --newfile IN OUT  write to new file\n\
  -o, --oldfile         write to old file (default)\n\
  -q, --quiet           quiet mode\n\
  -v, --verbose         verbose operation\n\
  -h, --help            display this help and exit\n\
  -V, --version         display version information\n";

#[derive(Clone, Copy, PartialEq, Eq)]
enum LineDirection {
    ToUnix,
    ToDos,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BomAction {
    Auto,
    Keep,
    Remove,
    Add,
}

fn convert_line_endings(input: &[u8], dir: LineDirection, mac_mode: bool, bom: BomAction) -> Vec<u8> {
    let has_bom = input.starts_with(&[0xef, 0xbb, 0xbf]);
    let body = if has_bom { &input[3..] } else { input };
    let mut out = Vec::with_capacity(input.len() + 16);

    match bom {
        BomAction::Add => out.extend_from_slice(&[0xef, 0xbb, 0xbf]),
        BomAction::Keep | BomAction::Auto if has_bom => out.extend_from_slice(&[0xef, 0xbb, 0xbf]),
        _ => {}
    }

    match dir {
        LineDirection::ToUnix => {
            let mut i = 0usize;
            while i < body.len() {
                if body[i] == b'\r' {
                    if i + 1 < body.len() && body[i + 1] == b'\n' {
                        out.push(b'\n');
                        i += 2;
                    } else if mac_mode {
                        out.push(b'\n');
                        i += 1;
                    } else {
                        out.push(b'\r');
                        i += 1;
                    }
                } else {
                    out.push(body[i]);
                    i += 1;
                }
            }
        }
        LineDirection::ToDos => {
            let mut i = 0usize;
            while i < body.len() {
                if body[i] == b'\r' {
                    if i + 1 < body.len() && body[i + 1] == b'\n' {
                        out.extend_from_slice(b"\r\n");
                        i += 2;
                    } else if mac_mode {
                        out.extend_from_slice(b"\r\n");
                        i += 1;
                    } else {
                        out.push(b'\r');
                        i += 1;
                    }
                } else if body[i] == b'\n' {
                    out.extend_from_slice(b"\r\n");
                    i += 1;
                } else {
                    out.push(body[i]);
                    i += 1;
                }
            }
        }
    }
    out
}

fn run_lineconv(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys, dir: LineDirection) -> i32 {
    let mut force = false;
    let mut keepdate = false;
    let mut newfile_mode = false;
    let mut info_only = false;
    let mut quiet = false;
    let mut mac_mode = false;
    let mut bom = BomAction::Auto;
    let mut files: Vec<&[u8]> = Vec::new();

    let mut i = 0usize;
    let mut end_opts = false;
    while i < args.len() {
        let a = args[i];
        if end_opts || !a.starts_with(b"-") || a == b"-" {
            files.push(a);
            i += 1;
            continue;
        }
        if a == b"--" {
            end_opts = true;
            i += 1;
            continue;
        }
        if a.starts_with(b"--") {
            let (name, val) = match a.iter().position(|&b| b == b'=') {
                Some(eq) => (&a[..eq], Some(&a[eq + 1..])),
                None => (a, None),
            };
            match name {
                b"--help" => return write_stdout_checked(sys, program_name, DOS2UNIX_HELP, 1).err().unwrap_or(0),
                b"--version" => {
                    let pname = String::from_utf8_lossy(short_program_name(program_name));
                    let msg = format!("{pname} (rustbox) 7.5.2\n");
                    return write_stdout_checked(sys, program_name, msg.as_bytes(), 1)
                        .err()
                        .unwrap_or(0);
                }
                b"--force" => force = true,
                b"--keepdate" => keepdate = true,
                b"--newfile" => newfile_mode = true,
                b"--oldfile" => newfile_mode = false,
                b"--info" => info_only = true,
                b"--quiet" => quiet = true,
                b"--keep-bom" => bom = BomAction::Keep,
                b"--remove-bom" => bom = BomAction::Remove,
                b"--add-bom" => bom = BomAction::Add,
                b"--verbose" | b"--allow-chown" | b"--follow-symlink" | b"--replace-symlink" | b"--skip-symlink" => {}
                b"--convmode" => {
                    let v = match val {
                        Some(v) => v,
                        None if i + 1 < args.len() => {
                            i += 1;
                            args[i]
                        }
                        None => return 1,
                    };
                    mac_mode = v.eq_ignore_ascii_case(b"mac");
                }
                _ => {
                    emit_stderr(sys, &format_error(program_name, None, a));
                    return 1;
                }
            }
            i += 1;
            continue;
        }

        let mut j = 1usize;
        while j < a.len() {
            match a[j] {
                b'h' => return write_stdout_checked(sys, program_name, DOS2UNIX_HELP, 1).err().unwrap_or(0),
                b'V' => {
                    let pname = String::from_utf8_lossy(short_program_name(program_name));
                    let msg = format!("{pname} (rustbox) 7.5.2\n");
                    return write_stdout_checked(sys, program_name, msg.as_bytes(), 1)
                        .err()
                        .unwrap_or(0);
                }
                b'f' => force = true,
                b'k' => keepdate = true,
                b'n' => newfile_mode = true,
                b'o' => newfile_mode = false,
                b'i' => info_only = true,
                b'q' => quiet = true,
                b'b' => bom = BomAction::Keep,
                b'r' => bom = BomAction::Remove,
                b'm' => bom = BomAction::Add,
                b'v' | b'l' | b'F' | b'R' | b'S' => {}
                b'c' => {
                    let v = if j + 1 < a.len() {
                        let r = &a[j + 1..];
                        j = a.len();
                        r
                    } else if i + 1 < args.len() {
                        i += 1;
                        j = a.len();
                        args[i]
                    } else {
                        return 1;
                    };
                    mac_mode = v.eq_ignore_ascii_case(b"mac");
                    continue;
                }
                _ => {
                    emit_stderr(sys, &format_error(program_name, None, a));
                    return 1;
                }
            }
            j += 1;
        }
        i += 1;
    }

    if files.is_empty() {
        let raw = match read_all_stdin(sys) {
            Ok(b) => b,
            Err(e) => {
                emit_stderr(sys, &format_error(program_name, Some(e), b"stdin"));
                return 1;
            }
        };
        if !force && raw.contains(&0) {
            return 0;
        }
        let converted = convert_line_endings(&raw, dir, mac_mode, bom);
        return write_stdout_checked(sys, program_name, &converted, 1).err().unwrap_or(0);
    }

    if newfile_mode {
        if !files.len().is_multiple_of(2) {
            emit_stderr(sys, &format_error(program_name, None, b"missing output file operand"));
            return 1;
        }
        for pair in files.chunks_exact(2) {
            let src = pair[0];
            let dst = pair[1];
            let st_opt = sys.stat(src, false).ok();
            let raw = match read_input_or_stdin(src, sys) {
                Ok(b) => b,
                Err(e) => {
                    emit_stderr(sys, &format_error(program_name, Some(e), src));
                    return 1;
                }
            };
            if !force && raw.contains(&0) {
                if !quiet {
                    emit_stderr(sys, &format_error(program_name, None, b"Skipping binary file"));
                }
                continue;
            }
            let conv = convert_line_endings(&raw, dir, mac_mode, bom);
            if dst == b"-" {
                if let Err(rc) = write_stdout_checked(sys, program_name, &conv, 1) {
                    return rc;
                }
            } else {
                if let Err(e) = write_dest_file(sys, dst, &conv) {
                    emit_stderr(sys, &format_error(program_name, Some(e), dst));
                    return 1;
                }
                if keepdate {
                    if let Some(st) = st_opt {
                        let _ = sys.utimensat_path(
                            None,
                            Some(dst),
                            Some([(st.atime_sec, st.atime_nsec), (st.mtime_sec, st.mtime_nsec)]),
                            false,
                        );
                    }
                }
            }
        }
        return 0;
    }

    let mut rc = 0i32;
    for path in files {
        if path == b"-" {
            let Ok(raw) = read_all_stdin(sys) else {
                rc = 1;
                continue;
            };
            if force || !raw.contains(&0) {
                let conv = convert_line_endings(&raw, dir, mac_mode, bom);
                if let Err(wrc) = write_stdout_checked(sys, program_name, &conv, 1) {
                    return wrc;
                }
            }
            continue;
        }

        let st_opt = sys.stat(path, false).ok();
        let raw = match sys.read_file(path) {
            Ok(b) => b,
            Err(e) => {
                emit_stderr(sys, &format_error(program_name, Some(e), path));
                rc = 1;
                continue;
            }
        };

        if info_only {
            let crlf = raw.windows(2).filter(|w| w == b"\r\n").count();
            let lf = raw.iter().filter(|&&b| b == b'\n').count() - crlf;
            let cr = raw.iter().filter(|&&b| b == b'\r').count() - crlf;
            let has_bom = if raw.starts_with(&[0xef, 0xbb, 0xbf]) { "UTF-8" } else { "no_bom" };
            let txt_bin = if raw.contains(&0) { "binary" } else { "text" };
            let line = format!(
                "{crlf:8}{lf:8}{cr:8}  {has_bom}  {txt_bin}    {}\n",
                String::from_utf8_lossy(path)
            );
            if let Err(wrc) = write_stdout_checked(sys, program_name, line.as_bytes(), 1) {
                return wrc;
            }
            continue;
        }

        if !force && raw.contains(&0) {
            if !quiet {
                emit_stderr(sys, &format_error(program_name, None, b"Skipping binary file"));
            }
            continue;
        }
        let conv = convert_line_endings(&raw, dir, mac_mode, bom);
        if let Err(e) = write_dest_file(sys, path, &conv) {
            emit_stderr(sys, &format_error(program_name, Some(e), path));
            rc = 1;
            continue;
        }
        if keepdate {
            if let Some(st) = st_opt {
                let _ = sys.utimensat_path(
                    None,
                    Some(path),
                    Some([(st.atime_sec, st.atime_nsec), (st.mtime_sec, st.mtime_nsec)]),
                    false,
                );
            }
        }
    }
    rc
}

pub fn run_dos2unix(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_lineconv(program_name, args, sys, LineDirection::ToUnix)
}

pub fn run_unix2dos(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_lineconv(program_name, args, sys, LineDirection::ToDos)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustbox_sys::mock::MockSys;

    #[test]
    fn xxd_tree_and_dos2unix_roundtrips() {
        // xxd + xxd -r
        let mut sys = MockSys::default();
        sys.stdin = b"ABC\n".to_vec();
        assert_eq!(run_xxd(b"xxd", &[b"-p"], &mut sys), 0);
        assert_eq!(sys.stdout, b"4142430a\n");

        let mut rev = MockSys::default();
        rev.stdin = sys.stdout.clone();
        assert_eq!(run_xxd(b"xxd", &[b"-r", b"-p"], &mut rev), 0);
        assert_eq!(rev.stdout, b"ABC\n");

        let mut full = MockSys::default();
        full.stdin = b"Hello world!".to_vec();
        assert_eq!(run_xxd(b"xxd", &[], &mut full), 0);
        let mut full_rev = MockSys::default();
        full_rev.stdin = full.stdout.clone();
        assert_eq!(run_xxd(b"xxd", &[b"-r"], &mut full_rev), 0);
        assert_eq!(full_rev.stdout, b"Hello world!");

        // tree
        let mut tr = MockSys::default();
        tr.dirs.push(b"root".to_vec());
        tr.dirs.push(b"root/sub".to_vec());
        tr.files.insert(b"root/a.txt".to_vec(), b"hi".to_vec());
        tr.files.insert(b"root/sub/b.txt".to_vec(), b"world".to_vec());
        assert_eq!(run_tree(b"tree", &[b"-J", b"root"], &mut tr), 0);
        let j = String::from_utf8_lossy(&tr.stdout);
        assert!(j.contains("\"name\":\"root\""));
        assert!(j.contains("\"name\":\"b.txt\""));

        // dos2unix & unix2dos
        let mut d2u = MockSys::default();
        d2u.stdin = b"a\r\nb\r\n".to_vec();
        assert_eq!(run_dos2unix(b"dos2unix", &[], &mut d2u), 0);
        assert_eq!(d2u.stdout, b"a\nb\n");
        let mut u2d = MockSys::default();
        u2d.stdin = d2u.stdout;
        assert_eq!(run_unix2dos(b"unix2dos", &[], &mut u2d), 0);
        assert_eq!(u2d.stdout, b"a\r\nb\r\n");
    }
}
