// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::cmp::Ordering;
use rustbox_core::diag::{format_error, short_program_name};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::regex_bre::{CompiledRegex, RegexSyntax, compile_regex};
use rustbox_core::util_linux::{parse_ul_size_or_err, ul_size_to_human};
use rustbox_sys::{FileStat, Sys};

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const SPECS: [OptSpec<'static>; 28] = [
    OptSpec { long: "content", short: Some(b'c'), arg_kind: OptArgKind::None, val: b'c' as i32 },
    OptSpec { long: "io-size", short: Some(b'b'), arg_kind: OptArgKind::Required, val: b'b' as i32 },
    OptSpec { long: "respect-dir", short: Some(b'd'), arg_kind: OptArgKind::None, val: b'd' as i32 },
    OptSpec { long: "respect-name", short: Some(b'f'), arg_kind: OptArgKind::None, val: b'f' as i32 },
    OptSpec { long: "prioritize-trees", short: Some(b'F'), arg_kind: OptArgKind::None, val: b'F' as i32 },
    OptSpec { long: "include", short: Some(b'i'), arg_kind: OptArgKind::Required, val: b'i' as i32 },
    OptSpec { long: "list-duplicates", short: Some(b'l'), arg_kind: OptArgKind::None, val: b'l' as i32 },
    OptSpec { long: "maximize", short: Some(b'm'), arg_kind: OptArgKind::None, val: b'm' as i32 },
    OptSpec { long: "minimize", short: Some(b'M'), arg_kind: OptArgKind::None, val: b'M' as i32 },
    OptSpec { long: "mount", short: None, arg_kind: OptArgKind::None, val: 256 },
    OptSpec { long: "dry-run", short: Some(b'n'), arg_kind: OptArgKind::None, val: b'n' as i32 },
    OptSpec { long: "ignore-owner", short: Some(b'o'), arg_kind: OptArgKind::None, val: b'o' as i32 },
    OptSpec { long: "keep-oldest", short: Some(b'O'), arg_kind: OptArgKind::None, val: b'O' as i32 },
    OptSpec { long: "ignore-mode", short: Some(b'p'), arg_kind: OptArgKind::None, val: b'p' as i32 },
    OptSpec { long: "quiet", short: Some(b'q'), arg_kind: OptArgKind::None, val: b'q' as i32 },
    OptSpec { long: "cache-size", short: Some(b'r'), arg_kind: OptArgKind::Required, val: b'r' as i32 },
    OptSpec { long: "reflink", short: None, arg_kind: OptArgKind::Optional, val: 257 },
    OptSpec { long: "skip-reflinks", short: None, arg_kind: OptArgKind::None, val: 258 },
    OptSpec { long: "minimum-size", short: Some(b's'), arg_kind: OptArgKind::Required, val: b's' as i32 },
    OptSpec { long: "maximum-size", short: Some(b'S'), arg_kind: OptArgKind::Required, val: b'S' as i32 },
    OptSpec { long: "ignore-time", short: Some(b't'), arg_kind: OptArgKind::None, val: b't' as i32 },
    OptSpec { long: "verbose", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'v' as i32 },
    OptSpec { long: "exclude", short: Some(b'x'), arg_kind: OptArgKind::Required, val: b'x' as i32 },
    OptSpec { long: "exclude-subtree", short: None, arg_kind: OptArgKind::Required, val: 259 },
    OptSpec { long: "respect-xattrs", short: Some(b'X'), arg_kind: OptArgKind::None, val: b'X' as i32 },
    OptSpec { long: "method", short: Some(b'y'), arg_kind: OptArgKind::Required, val: b'y' as i32 },
    OptSpec { long: "zero", short: Some(b'z'), arg_kind: OptArgKind::None, val: b'z' as i32 },
    OptSpec { long: "help", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
];

const VER_SPEC: [OptSpec<'static>; 1] = [OptSpec {
    long: "version",
    short: Some(b'V'),
    arg_kind: OptArgKind::None,
    val: b'V' as i32,
}];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let prog = core::str::from_utf8(short_program_name(program_name)).unwrap_or("hardlink");
    format!(
        "\nUsage:\n {prog} [options] <directory>|<file> ...\n\n\
         Consolidate duplicate files using hardlinks.\n\n\
         Options:\n \
         -c, --content              compare only file contents, same as -pot\n \
         -b, --io-size <size>       I/O buffer size for file reading\n                              \
                                    (speedup, using more RAM)\n \
         -d, --respect-dir          directory names have to be identical\n \
         -f, --respect-name         filenames have to be identical\n \
         -F, --prioritize-trees     files found in the earliest specified top-level\n                              \
                                    directory have higher priority (but this has\n                              \
                                    lower precedence than --maximize/--minimize)\n \
         -i, --include <regex>      regular expression to include files/dirs\n \
         -l, --list-duplicates      just list paths of duplicates, don't link them\n \
         -m, --maximize             keep the file with the most links\n \
         -M, --minimize             keep the file with the fewest links\n     \
             --mount                stay within the same filesystem\n \
         -n, --dry-run              don't actually link anything\n \
         -o, --ignore-owner         ignore owner changes\n \
         -O, --keep-oldest          keep the oldest file of multiple equal files\n                              \
                                    (lower precedence than minimize/maximize)\n \
         -p, --ignore-mode          ignore changes of file mode\n \
         -q, --quiet                quiet mode - don't print anything\n \
         -r, --cache-size <size>    memory limit for cached file content data\n     \
             --reflink[=<when>]     create clone/CoW copies (auto, always, never)\n     \
             --skip-reflinks        skip already cloned files (enabled on --reflink)\n \
         -s, --minimum-size <size>  minimum size for files\n \
         -S, --maximum-size <size>  maximum size for files\n \
         -t, --ignore-time          ignore timestamps (when testing for equality)\n \
         -v, --verbose              verbose output (repeat for more verbosity)\n \
         -x, --exclude <regex>      regular expression to exclude files\n     \
             --exclude-subtree <regex>  regular expression to exclude directories\n \
         -X, --respect-xattrs       respect extended attributes\n \
         -y, --method <name>        file content comparison method\n \
         -z, --zero                 delimit output with NULs instead of newlines\n\n \
         -h, --help                 display this help\n \
         -V, --version              display version\n\n\
         For more details see hardlink(1).\n",
        prog = prog
    )
    .into_bytes()
}

struct Opts {
    respect_mode: bool,
    respect_owner: bool,
    respect_time: bool,
    respect_name: bool,
    respect_dir: bool,
    maximise: bool,
    minimise: bool,
    prio_trees: bool,
    keep_oldest: bool,
    dry_run: bool,
    quiet: bool,
    list_duplicates: bool,
    zero_delim: bool,
    stay_mount: bool,
    min_size: u64,
    max_size: u64,
    include: Vec<CompiledRegex>,
    exclude: Vec<CompiledRegex>,
    exclude_subtree: Vec<CompiledRegex>,
    method: &'static str,
}

#[derive(Clone)]
struct LinkEntry {
    path: Vec<u8>,
    dir_rel: Vec<u8>,
    base_name: Vec<u8>,
}

struct InodeNode {
    st: FileStat,
    tree_seq: usize,
    links: Vec<LinkEntry>,
}

fn join_path(dir: &[u8], name: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(dir.len() + 1 + name.len());
    out.extend_from_slice(dir);
    if !out.ends_with(b"/") {
        out.push(b'/');
    }
    out.extend_from_slice(name);
    out
}

fn rel_dir_part(path: &[u8], root_len: usize) -> Vec<u8> {
    let after_root = if path.len() > root_len {
        let mut s = &path[root_len..];
        while s.starts_with(b"/") {
            s = &s[1..];
        }
        s
    } else {
        b""
    };
    if let Some(pos) = after_root.iter().rposition(|&b| b == b'/') {
        after_root[..pos].to_vec()
    } else {
        Vec::new()
    }
}

fn base_part(path: &[u8]) -> Vec<u8> {
    match path.iter().rposition(|&b| b == b'/') {
        Some(pos) => path[pos + 1..].to_vec(),
        None => path.to_vec(),
    }
}

fn match_any(res: &[CompiledRegex], path: &[u8]) -> bool {
    res.iter().any(|r| r.has_match(path))
}

fn walk_path(
    sys: &mut dyn Sys,
    path: &[u8],
    root_len: usize,
    root_dev: u64,
    tree_seq: usize,
    opts: &Opts,
    files_count: &mut usize,
    by_ino: &mut BTreeMap<(u64, u64), InodeNode>,
) {
    let Ok(st) = sys.stat(path, false) else {
        return;
    };
    if opts.stay_mount && st.dev != root_dev {
        return;
    }
    let kind = st.mode & 0o170000;
    if kind == 0o040000 {
        if !opts.exclude_subtree.is_empty() && match_any(&opts.exclude_subtree, path) {
            return;
        }
        let Ok(mut entries) = sys.read_dir(path) else {
            return;
        };
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        for (name, _) in entries {
            if name == b"." || name == b".." {
                continue;
            }
            let child = join_path(path, &name);
            walk_path(sys, &child, root_len, root_dev, tree_seq, opts, files_count, by_ino);
        }
        return;
    }
    if kind != 0o100000 {
        return;
    }
    let included = match_any(&opts.include, path);
    let excluded = match_any(&opts.exclude, path);
    if (!opts.exclude.is_empty() && excluded && !included)
        || (opts.exclude.is_empty() && !opts.include.is_empty() && !included)
    {
        return;
    }
    *files_count += 1;
    let sz = st.size.max(0) as u64;
    if sz < opts.min_size || (opts.max_size > 0 && sz > opts.max_size) {
        return;
    }
    let entry = LinkEntry {
        path: path.to_vec(),
        dir_rel: rel_dir_part(path, root_len),
        base_name: base_part(path),
    };
    let key = (st.dev, st.ino);
    if let Some(node) = by_ino.get_mut(&key) {
        if !node.links.iter().any(|l| l.path == path) {
            node.links.push(entry);
        }
    } else {
        by_ino.insert(
            key,
            InodeNode {
                st,
                tree_seq,
                links: alloc::vec![entry],
            },
        );
    }
}

fn master_better(a: &InodeNode, b: &InodeNode, opts: &Opts) -> Ordering {
    if opts.maximise {
        let ord = b.st.nlink.cmp(&a.st.nlink);
        if ord != Ordering::Equal {
            return ord;
        }
    }
    if opts.minimise {
        let ord = a.st.nlink.cmp(&b.st.nlink);
        if ord != Ordering::Equal {
            return ord;
        }
    }
    if opts.prio_trees {
        let ord = a.tree_seq.cmp(&b.tree_seq);
        if ord != Ordering::Equal {
            return ord;
        }
    }
    let ord = if opts.keep_oldest {
        a.st.mtime_sec.cmp(&b.st.mtime_sec)
    } else {
        b.st.mtime_sec.cmp(&a.st.mtime_sec)
    };
    if ord != Ordering::Equal {
        return ord;
    }
    a.st.ino.cmp(&b.st.ino)
}

fn may_link(a: &InodeNode, b: &InodeNode, opts: &Opts) -> bool {
    a.st.size == b.st.size
        && a.st.dev == b.st.dev
        && a.st.ino != b.st.ino
        && (!opts.respect_mode || a.st.mode == b.st.mode)
        && (!opts.respect_owner || (a.st.uid == b.st.uid && a.st.gid == b.st.gid))
        && (!opts.respect_time || a.st.mtime_sec == b.st.mtime_sec)
        && (!opts.respect_name || a.links[0].base_name == b.links[0].base_name)
        && (!opts.respect_dir || a.links[0].dir_rel == b.links[0].dir_rel)
}

fn files_equal(sys: &mut dyn Sys, p1: &[u8], p2: &[u8]) -> Result<bool, i32> {
    let f1 = sys.open_file_read(p1)?;
    let f2 = match sys.open_file_read(p2) {
        Ok(f) => f,
        Err(e) => {
            let _ = sys.close_fd(f1);
            return Err(e);
        }
    };
    let mut b1 = [0u8; 8192];
    let mut b2 = [0u8; 8192];
    let eq = loop {
        let n1 = match sys.read_fd(f1, &mut b1) {
            Ok(n) => n,
            Err(e) => {
                let _ = sys.close_fd(f1);
                let _ = sys.close_fd(f2);
                return Err(e);
            }
        };
        let n2 = match sys.read_fd(f2, &mut b2) {
            Ok(n) => n,
            Err(e) => {
                let _ = sys.close_fd(f1);
                let _ = sys.close_fd(f2);
                return Err(e);
            }
        };
        if n1 != n2 || b1[..n1] != b2[..n2] {
            break false;
        }
        if n1 == 0 {
            break true;
        }
    };
    let _ = sys.close_fd(f1);
    let _ = sys.close_fd(f2);
    Ok(eq)
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut all_specs = Vec::with_capacity(SPECS.len() + VER_SPEC.len());
    all_specs.extend_from_slice(&SPECS);
    all_specs.extend_from_slice(&VER_SPEC);

    let locale = current_locale(sys);
    let parsed = match parse_getopt_long(
        program_name,
        args,
        &all_specs,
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

    let mut opts = Opts {
        respect_mode: true,
        respect_owner: true,
        respect_time: true,
        respect_name: false,
        respect_dir: false,
        maximise: false,
        minimise: false,
        prio_trees: false,
        keep_oldest: false,
        dry_run: false,
        quiet: false,
        list_duplicates: false,
        zero_delim: false,
        stay_mount: false,
        min_size: 1,
        max_size: 0,
        include: Vec::new(),
        exclude: Vec::new(),
        exclude_subtree: Vec::new(),
        method: "memcmp",
    };

    let prog = core::str::from_utf8(short_program_name(program_name)).unwrap_or("hardlink");
    for ev in &parsed.events {
        match *ev {
            OptEvent::Help | OptEvent::Option { val: 104, .. } => {
                let h = help_text(program_name);
                return match write_stdout_checked(sys, program_name, &h, 1) {
                    Ok(()) => 0,
                    Err(c) => c,
                };
            }
            OptEvent::Version | OptEvent::Option { val: 86, .. } => {
                let line = format!(
                    "{prog} from util-linux 2.42.4 (features: reflink, cryptoapi, ftw_skip_subtree)\n"
                );
                return match write_stdout_checked(sys, program_name, line.as_bytes(), 1) {
                    Ok(()) => 0,
                    Err(c) => c,
                };
            }
            OptEvent::Option { val: 99, .. } => {
                opts.respect_mode = false;
                opts.respect_owner = false;
                opts.respect_time = false;
            }
            OptEvent::Option { val: 100, .. } => opts.respect_dir = true,
            OptEvent::Option { val: 102, .. } => opts.respect_name = true,
            OptEvent::Option { val: 70, .. } => opts.prio_trees = true,
            OptEvent::Option { val: 108, .. } => opts.list_duplicates = true,
            OptEvent::Option { val: 109, .. } => opts.maximise = true,
            OptEvent::Option { val: 77, .. } => opts.minimise = true,
            OptEvent::Option { val: 256, .. } => opts.stay_mount = true,
            OptEvent::Option { val: 110, .. } => opts.dry_run = true,
            OptEvent::Option { val: 111, .. } => opts.respect_owner = false,
            OptEvent::Option { val: 79, .. } => opts.keep_oldest = true,
            OptEvent::Option { val: 112, .. } => opts.respect_mode = false,
            OptEvent::Option { val: 113, .. } => opts.quiet = true,
            OptEvent::Option { val: 116, .. } => opts.respect_time = false,
            OptEvent::Option { val: 122, .. } => opts.zero_delim = true,
            OptEvent::Option { val: 115, arg: Some(a) } => {
                match parse_ul_size_or_err(program_name, a, b"failed to parse minimum size") {
                    Ok(v) => opts.min_size = v,
                    Err(e) => {
                        emit_stderr(sys, &e);
                        return 1;
                    }
                }
            }
            OptEvent::Option { val: 83, arg: Some(a) } => {
                match parse_ul_size_or_err(program_name, a, b"failed to parse maximum size") {
                    Ok(v) => opts.max_size = v,
                    Err(e) => {
                        emit_stderr(sys, &e);
                        return 1;
                    }
                }
            }
            OptEvent::Option { val: 105, arg: Some(a) } => {
                match compile_regex(a, RegexSyntax::PosixExtended) {
                    Ok(r) => opts.include.push(r),
                    Err(e) => {
                        emit_stderr(sys, format!("{prog}: invalid regex: {}\n", String::from_utf8_lossy(e)).as_bytes());
                        return 1;
                    }
                }
            }
            OptEvent::Option { val: 120, arg: Some(a) } => {
                match compile_regex(a, RegexSyntax::PosixExtended) {
                    Ok(r) => opts.exclude.push(r),
                    Err(e) => {
                        emit_stderr(sys, format!("{prog}: invalid regex: {}\n", String::from_utf8_lossy(e)).as_bytes());
                        return 1;
                    }
                }
            }
            OptEvent::Option { val: 259, arg: Some(a) } => {
                match compile_regex(a, RegexSyntax::PosixExtended) {
                    Ok(r) => opts.exclude_subtree.push(r),
                    Err(e) => {
                        emit_stderr(sys, format!("{prog}: invalid regex: {}\n", String::from_utf8_lossy(e)).as_bytes());
                        return 1;
                    }
                }
            }
            OptEvent::Option { val: 121, arg: Some(a) } => {
                opts.method = match a {
                    b"memcmp" => "memcmp",
                    b"sha256" => "sha256",
                    _ => {
                        emit_stderr(sys, format!("{prog}: unknown method '{}'\n", String::from_utf8_lossy(a)).as_bytes());
                        return 1;
                    }
                };
            }
            _ => {}
        }
    }

    if parsed.operands.is_empty() {
        emit_stderr(sys, format!("{prog}: no directory or file specified\n").as_bytes());
        return 1;
    }

    let t_start = sys.clock_boottime_timespec().unwrap_or((0, 0));
    let mut files_count = 0usize;
    let mut by_ino: BTreeMap<(u64, u64), InodeNode> = BTreeMap::new();

    for (seq, op) in parsed.operands.iter().enumerate() {
        let root_dev = sys.stat(op, false).map(|s| s.dev).unwrap_or(0);
        walk_path(
            sys,
            op,
            op.len(),
            root_dev,
            seq,
            &opts,
            &mut files_count,
            &mut by_ino,
        );
    }

    let mut buckets: BTreeMap<i64, Vec<InodeNode>> = BTreeMap::new();
    for node in by_ino.into_values() {
        buckets.entry(node.st.size).or_default().push(node);
    }

    let mut linked = 0usize;
    let mut comparisons = 0usize;
    let mut saved = 0u64;
    let mut dup_out = Vec::new();

    for (_size, mut group) in buckets {
        if group.len() < 2 {
            continue;
        }
        group.sort_by(|a, b| master_better(a, b, &opts));
        for i in 0..group.len() {
            if group[i].links.is_empty() {
                continue;
            }
            for j in (i + 1)..group.len() {
                if group[j].links.is_empty() || !may_link(&group[i], &group[j], &opts) {
                    continue;
                }
                comparisons += 1;
                let eq = match files_equal(sys, &group[i].links[0].path, &group[j].links[0].path) {
                    Ok(v) => v,
                    Err(_) => false,
                };
                if !eq {
                    continue;
                }
                if opts.list_duplicates {
                    let delim = if opts.zero_delim { b'\0' } else { b'\n' };
                    for l in &group[j].links {
                        dup_out.extend_from_slice(&l.path);
                        dup_out.push(delim);
                    }
                    continue;
                }
                let master_path = group[i].links[0].path.clone();
                let mut remaining = Vec::new();
                for l in core::mem::take(&mut group[j].links) {
                    if !opts.dry_run {
                        let mut tmp_path = l.path.clone();
                        tmp_path.extend_from_slice(b".hardlink-temporary");
                        if let Err(e) = sys.link(&master_path, &tmp_path) {
                            let mut m = Vec::from(&b"cannot link "[..]);
                            m.extend_from_slice(&master_path);
                            m.extend_from_slice(b" to ");
                            m.extend_from_slice(&tmp_path);
                            emit_stderr(sys, &format_error(program_name, Some(e), &m));
                            remaining.push(l);
                            continue;
                        }
                        if let Err(e) = sys.rename_noreplace(&tmp_path, &l.path, false) {
                            let _ = sys.unlink(&tmp_path);
                            let mut m = Vec::from(&b"cannot rename "[..]);
                            m.extend_from_slice(&master_path);
                            m.extend_from_slice(b" to ");
                            m.extend_from_slice(&tmp_path);
                            emit_stderr(sys, &format_error(program_name, Some(e), &m));
                            remaining.push(l);
                            continue;
                        }
                    }
                    linked += 1;
                    group[i].st.nlink += 1;
                    if group[j].st.nlink > 0 {
                        group[j].st.nlink -= 1;
                    }
                    if group[j].st.nlink == 0 {
                        saved = saved.saturating_add(group[i].st.size.max(0) as u64);
                    }
                    group[i].links.push(l);
                }
                group[j].links = remaining;
            }
        }
    }

    if opts.list_duplicates {
        return match write_stdout_checked(sys, program_name, &dup_out, 1) {
            Ok(()) => 0,
            Err(c) => c,
        };
    }
    if opts.quiet {
        return 0;
    }

    let t_end = sys.clock_boottime_timespec().unwrap_or(t_start);
    let mut ds = t_end.0 - t_start.0;
    let mut dns = t_end.1 - t_start.1;
    if dns < 0 {
        ds -= 1;
        dns += 1_000_000_000;
    }
    if ds < 0 {
        ds = 0;
        dns = 0;
    }
    let usec = dns / 1000;
    let saved_h = ul_size_to_human(saved, true, true, true);
    let summary = format!(
        "{:<25} {}\n\
         {:<25} {}\n\
         {:<25} {}\n\
         {:<25} {} files\n\
         {:<25} 0 xattrs\n\
         {:<25} {} files\n\
         {:<25} {}\n\
         {:<25} {}.{:06} seconds\n",
        "Mode:",
        if opts.dry_run { "dry-run" } else { "real" },
        "Method:",
        opts.method,
        "Files:",
        files_count,
        "Linked:",
        linked,
        "Compared:",
        "Compared:",
        comparisons,
        "Saved:",
        String::from_utf8_lossy(&saved_h),
        "Duration:",
        ds,
        usec,
    );

    match write_stdout_checked(sys, program_name, summary.as_bytes(), 1) {
        Ok(()) => 0,
        Err(c) => c,
    }
}
