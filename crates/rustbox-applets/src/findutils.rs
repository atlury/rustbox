// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::dev_text_tools::{
    locate02_escape_hi, locate02_escape_lo, locate02_escape_unpack, locate02_is_single_byte,
};
use rustbox_core::fnmatch_glob::fnmatch_noflags;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::regex_bre::{CompiledRegex, RegexSyntax, compile_regex_icase};
use rustbox_sys::{FileKind, FileStat, Sys, TimeoutOutcome};

use crate::common::{
    current_locale, emit_stderr, finish_stdout, is_posixly_correct, read_all_stdin,
    write_stdout_checked,
};
use crate::wave27_catalog::{
    FIND_HELP, FIND_VERSION, LOCATE_HELP, LOCATE_VERSION, UPDATEDB_HELP, UPDATEDB_VERSION,
    XARGS_HELP, XARGS_VERSION,
};

#[derive(Clone)]
enum FindExpr {
    True,
    False,
    Not(alloc::boxed::Box<FindExpr>),
    And(alloc::boxed::Box<FindExpr>, alloc::boxed::Box<FindExpr>),
    Or(alloc::boxed::Box<FindExpr>, alloc::boxed::Box<FindExpr>),
    Comma(alloc::boxed::Box<FindExpr>, alloc::boxed::Box<FindExpr>),
    Name { pat: Vec<u8>, icase: bool },
    PathPat { pat: Vec<u8>, icase: bool },
    Type(u8),
    Empty,
    Delete,
    Print { nul: bool },
    Printf(Vec<u8>),
    Exec(Vec<Vec<u8>>),
}

impl FindExpr {
    fn has_action(&self) -> bool {
        match self {
            FindExpr::Delete | FindExpr::Print { .. } | FindExpr::Printf(_) | FindExpr::Exec(_) => {
                true
            }
            FindExpr::Not(x) => x.has_action(),
            FindExpr::And(a, b) | FindExpr::Or(a, b) | FindExpr::Comma(a, b) => {
                a.has_action() || b.has_action()
            }
            _ => false,
        }
    }
}

struct FindOpts {
    mindepth: Option<usize>,
    maxdepth: Option<usize>,
    depth_first: bool,
    follow: bool,
}

fn parse_find_expr(
    toks: &[&[u8]],
    pos: &mut usize,
    opts: &mut FindOpts,
) -> Result<FindExpr, Vec<u8>> {
    parse_comma(toks, pos, opts)
}

fn parse_comma(toks: &[&[u8]], pos: &mut usize, opts: &mut FindOpts) -> Result<FindExpr, Vec<u8>> {
    let mut left = parse_or(toks, pos, opts)?;
    while *pos < toks.len() && toks[*pos] == b"," {
        *pos += 1;
        let right = parse_or(toks, pos, opts)?;
        left = FindExpr::Comma(alloc::boxed::Box::new(left), alloc::boxed::Box::new(right));
    }
    Ok(left)
}

fn parse_or(toks: &[&[u8]], pos: &mut usize, opts: &mut FindOpts) -> Result<FindExpr, Vec<u8>> {
    let mut left = parse_and(toks, pos, opts)?;
    while *pos < toks.len() && (toks[*pos] == b"-o" || toks[*pos] == b"-or") {
        *pos += 1;
        let right = parse_and(toks, pos, opts)?;
        left = FindExpr::Or(alloc::boxed::Box::new(left), alloc::boxed::Box::new(right));
    }
    Ok(left)
}

fn parse_and(toks: &[&[u8]], pos: &mut usize, opts: &mut FindOpts) -> Result<FindExpr, Vec<u8>> {
    let mut left = parse_unary(toks, pos, opts)?;
    while *pos < toks.len() {
        let t = toks[*pos];
        if t == b"-o" || t == b"-or" || t == b"," || t == b")" {
            break;
        }
        if t == b"-a" || t == b"-and" {
            *pos += 1;
        }
        let right = parse_unary(toks, pos, opts)?;
        left = FindExpr::And(alloc::boxed::Box::new(left), alloc::boxed::Box::new(right));
    }
    Ok(left)
}

fn parse_unary(toks: &[&[u8]], pos: &mut usize, opts: &mut FindOpts) -> Result<FindExpr, Vec<u8>> {
    if *pos >= toks.len() {
        return Ok(FindExpr::True);
    }
    if toks[*pos] == b"!" || toks[*pos] == b"-not" {
        *pos += 1;
        return Ok(FindExpr::Not(alloc::boxed::Box::new(parse_unary(
            toks, pos, opts,
        )?)));
    }
    if toks[*pos] == b"(" {
        *pos += 1;
        let inner = parse_comma(toks, pos, opts)?;
        if *pos < toks.len() && toks[*pos] == b")" {
            *pos += 1;
        }
        return Ok(inner);
    }
    let t = toks[*pos];
    *pos += 1;
    match t {
        b"-true" => Ok(FindExpr::True),
        b"-false" => Ok(FindExpr::False),
        b"-mindepth" => {
            let v = toks.get(*pos).and_then(|s| core::str::from_utf8(s).ok()).and_then(|s| s.parse::<usize>().ok());
            if let Some(n) = v {
                *pos += 1;
                opts.mindepth = Some(n);
                Ok(FindExpr::True)
            } else {
                Err(t.to_vec())
            }
        }
        b"-maxdepth" => {
            let v = toks.get(*pos).and_then(|s| core::str::from_utf8(s).ok()).and_then(|s| s.parse::<usize>().ok());
            if let Some(n) = v {
                *pos += 1;
                opts.maxdepth = Some(n);
                Ok(FindExpr::True)
            } else {
                Err(t.to_vec())
            }
        }
        b"-depth" | b"-d" => {
            opts.depth_first = true;
            Ok(FindExpr::True)
        }
        b"-delete" => {
            opts.depth_first = true;
            Ok(FindExpr::Delete)
        }
        b"-name" => {
            let pat = toks.get(*pos).ok_or_else(|| t.to_vec())?;
            *pos += 1;
            Ok(FindExpr::Name { pat: pat.to_vec(), icase: false })
        }
        b"-iname" => {
            let pat = toks.get(*pos).ok_or_else(|| t.to_vec())?;
            *pos += 1;
            Ok(FindExpr::Name { pat: pat.to_vec(), icase: true })
        }
        b"-path" | b"-wholename" => {
            let pat = toks.get(*pos).ok_or_else(|| t.to_vec())?;
            *pos += 1;
            Ok(FindExpr::PathPat { pat: pat.to_vec(), icase: false })
        }
        b"-ipath" | b"-iwholename" => {
            let pat = toks.get(*pos).ok_or_else(|| t.to_vec())?;
            *pos += 1;
            Ok(FindExpr::PathPat { pat: pat.to_vec(), icase: true })
        }
        b"-type" => {
            let arg = toks.get(*pos).ok_or_else(|| t.to_vec())?;
            *pos += 1;
            if arg.is_empty() {
                return Err(t.to_vec());
            }
            Ok(FindExpr::Type(arg[0]))
        }
        b"-empty" => Ok(FindExpr::Empty),
        b"-print" => Ok(FindExpr::Print { nul: false }),
        b"-print0" => Ok(FindExpr::Print { nul: true }),
        b"-printf" => {
            let arg = toks.get(*pos).ok_or_else(|| t.to_vec())?;
            *pos += 1;
            Ok(FindExpr::Printf(arg.to_vec()))
        }
        b"-exec" => {
            let mut argv = Vec::new();
            while *pos < toks.len() && toks[*pos] != b";" {
                argv.push(toks[*pos].to_vec());
                *pos += 1;
            }
            if *pos >= toks.len() || argv.is_empty() {
                return Err(t.to_vec());
            }
            *pos += 1;
            Ok(FindExpr::Exec(argv))
        }
        _ => Err(t.to_vec()),
    }
}

fn find_relative_p<'a>(path: &'a [u8], root: &[u8]) -> &'a [u8] {
    if path == root {
        return b"";
    }
    if path.starts_with(root) {
        let mut rest = &path[root.len()..];
        while rest.starts_with(b"/") {
            rest = &rest[1..];
        }
        return rest;
    }
    path
}

fn format_printf(sys: &dyn Sys, fmt: &[u8], path: &[u8], root: &[u8], st: &FileStat) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < fmt.len() {
        if fmt[i] == b'\\' && i + 1 < fmt.len() {
            match fmt[i + 1] {
                b'n' => out.push(b'\n'),
                b't' => out.push(b'\t'),
                b'r' => out.push(b'\r'),
                b'0' => out.push(0),
                b'\\' => out.push(b'\\'),
                c => {
                    out.push(b'\\');
                    out.push(c);
                }
            }
            i += 2;
            continue;
        }
        if fmt[i] == b'%' && i + 1 < fmt.len() {
            match fmt[i + 1] {
                b'p' => out.extend_from_slice(path),
                b'P' => out.extend_from_slice(find_relative_p(path, root)),
                b'f' => {
                    let base = path.rsplit(|&b| b == b'/').next().unwrap_or(path);
                    out.extend_from_slice(base);
                }
                b's' => out.extend_from_slice(format!("{}", st.size).as_bytes()),
                b'l' => {
                    if (st.mode & 0o170000) == 0o120000 {
                        if let Ok(tgt) = sys.readlink(path) {
                            out.extend_from_slice(&tgt);
                        }
                    }
                }
                b'%' => out.push(b'%'),
                c => {
                    out.push(b'%');
                    out.push(c);
                }
            }
            i += 2;
            continue;
        }
        out.push(fmt[i]);
        i += 1;
    }
    out
}

fn eval_find_expr(
    sys: &mut dyn Sys,
    expr: &FindExpr,
    path: &[u8],
    root: &[u8],
    st: &FileStat,
    out: &mut Vec<u8>,
) -> bool {
    match expr {
        FindExpr::True => true,
        FindExpr::False => false,
        FindExpr::Not(e) => !eval_find_expr(sys, e, path, root, st, out),
        FindExpr::And(a, b) => {
            eval_find_expr(sys, a, path, root, st, out)
                && eval_find_expr(sys, b, path, root, st, out)
        }
        FindExpr::Or(a, b) => {
            eval_find_expr(sys, a, path, root, st, out)
                || eval_find_expr(sys, b, path, root, st, out)
        }
        FindExpr::Comma(a, b) => {
            let _ = eval_find_expr(sys, a, path, root, st, out);
            eval_find_expr(sys, b, path, root, st, out)
        }
        FindExpr::Delete => {
            if (st.mode & 0o170000) == 0o040000 {
                sys.rmdir(path).is_ok()
            } else {
                sys.unlink(path).is_ok()
            }
        }
        FindExpr::Name { pat, icase } => {
            let base = if path == b"/" {
                b"/".as_slice()
            } else {
                let trimmed = path.strip_suffix(b"/").unwrap_or(path);
                trimmed.rsplit(|&b| b == b'/').next().unwrap_or(trimmed)
            };
            if *icase {
                let p_low: Vec<u8> = pat.iter().map(|b| b.to_ascii_lowercase()).collect();
                let b_low: Vec<u8> = base.iter().map(|b| b.to_ascii_lowercase()).collect();
                fnmatch_noflags(&p_low, &b_low)
            } else {
                fnmatch_noflags(pat, base)
            }
        }
        FindExpr::PathPat { pat, icase } => {
            if *icase {
                let p_low: Vec<u8> = pat.iter().map(|b| b.to_ascii_lowercase()).collect();
                let s_low: Vec<u8> = path.iter().map(|b| b.to_ascii_lowercase()).collect();
                fnmatch_noflags(&p_low, &s_low)
            } else {
                fnmatch_noflags(pat, path)
            }
        }
        FindExpr::Type(c) => {
            let fmt = st.mode & 0o170000;
            match *c {
                b'f' => fmt == 0o100000,
                b'd' => fmt == 0o040000,
                b'l' => fmt == 0o120000,
                b'p' => fmt == 0o010000,
                b'c' => fmt == 0o020000,
                b'b' => fmt == 0o060000,
                b's' => fmt == 0o140000,
                _ => false,
            }
        }
        FindExpr::Empty => {
            let fmt = st.mode & 0o170000;
            if fmt == 0o100000 {
                st.size == 0
            } else if fmt == 0o040000 {
                sys.read_dir(path)
                    .map(|e| e.iter().all(|(n, _)| n == b"." || n == b".."))
                    .unwrap_or(false)
            } else {
                false
            }
        }
        FindExpr::Print { nul } => {
            out.extend_from_slice(path);
            out.push(if *nul { 0 } else { b'\n' });
            true
        }
        FindExpr::Printf(fmt) => {
            out.extend_from_slice(&format_printf(sys, fmt, path, root, st));
            true
        }
        FindExpr::Exec(argv_tmpl) => {
            let mut argv_owned: Vec<Vec<u8>> = Vec::with_capacity(argv_tmpl.len());
            for a in argv_tmpl {
                if a == b"{}" {
                    argv_owned.push(path.to_vec());
                } else {
                    argv_owned.push(a.clone());
                }
            }
            let argv_refs: Vec<&[u8]> = argv_owned.iter().map(|v| v.as_slice()).collect();
            if !out.is_empty() {
                if write_stdout_checked(sys, b"find", out, 1).is_err() {
                    return false;
                }
                out.clear();
            }
            let _ = sys.flush_stdout();
            matches!(
                sys.run_with_timeout(&argv_owned[0], &argv_refs, None, None, 15, true, None, None),
                TimeoutOutcome::Exited { code: 0, .. }
            )
        }
    }
}

fn walk_find(
    sys: &mut dyn Sys,
    path: &[u8],
    root: &[u8],
    depth: usize,
    opts: &FindOpts,
    expr: &FindExpr,
    out: &mut Vec<u8>,
) {
    let Ok(st) = sys.stat(path, opts.follow) else {
        return;
    };
    let min_ok = opts.mindepth.map(|m| depth >= m).unwrap_or(true);
    let max_ok = opts.maxdepth.map(|m| depth <= m).unwrap_or(true);
    if max_ok && !opts.depth_first && min_ok {
        eval_find_expr(sys, expr, path, root, &st, out);
    }
    let is_dir = (st.mode & 0o170000) == 0o040000;
    let can_descend = opts.maxdepth.map(|m| depth < m).unwrap_or(true);
    if is_dir && can_descend {
        if let Ok(entries) = sys.read_dir(path) {
            for (name, _) in entries {
                if name == b"." || name == b".." {
                    continue;
                }
                let mut child = path.to_vec();
                if !child.ends_with(b"/") {
                    child.push(b'/');
                }
                child.extend_from_slice(&name);
                walk_find(sys, &child, root, depth + 1, opts, expr, out);
            }
        }
    }
    if max_ok && opts.depth_first && min_ok {
        eval_find_expr(sys, expr, path, root, &st, out);
    }
}

pub fn run_find(sys: &mut dyn Sys, args: &[&[u8]]) -> i32 {
    let prog = args.first().copied().unwrap_or(b"find");
    let mut i = 1usize;
    let mut follow = false;
    while i < args.len() {
        let a = args[i];
        match a {
            b"-L" => follow = true,
            b"-P" => follow = false,
            b"-H" => {}
            b"-D" => {
                if i + 1 < args.len() {
                    i += 1;
                }
            }
            b"--" => {
                i += 1;
                break;
            }
            b"--help" => {
                if let Err(c) = write_stdout_checked(sys, prog, FIND_HELP, 1) {
                    return c;
                }
                return finish_stdout(sys, prog, 0, 1);
            }
            b"--version" => {
                if let Err(c) = write_stdout_checked(sys, prog, FIND_VERSION, 1) {
                    return c;
                }
                return finish_stdout(sys, prog, 0, 1);
            }
            _ if a.starts_with(b"-O") => {}
            _ => break,
        }
        i += 1;
    }

    let mut roots: Vec<&[u8]> = Vec::new();
    while i < args.len() {
        let a = args[i];
        if a.starts_with(b"-") || a == b"!" || a == b"(" || a == b"," {
            break;
        }
        roots.push(a);
        i += 1;
    }
    if roots.is_empty() {
        roots.push(b".");
    }

    let mut opts = FindOpts {
        mindepth: None,
        maxdepth: None,
        depth_first: false,
        follow,
    };
    let mut pos = 0usize;
    let expr = if i < args.len() {
        match parse_find_expr(&args[i..], &mut pos, &mut opts) {
            Ok(e) => {
                if !e.has_action() {
                    FindExpr::And(
                        alloc::boxed::Box::new(e),
                        alloc::boxed::Box::new(FindExpr::Print { nul: false }),
                    )
                } else {
                    e
                }
            }
            Err(bad) => {
                let mut msg = b"find: unknown predicate `".to_vec();
                msg.extend_from_slice(&bad);
                msg.extend_from_slice(b"'\n");
                emit_stderr(sys, &msg);
                return 1;
            }
        }
    } else {
        FindExpr::Print { nul: false }
    };

    let mut out = Vec::new();
    for root in roots {
        walk_find(sys, root, root, 0, &opts, &expr, &mut out);
    }
    if !out.is_empty() {
        if let Err(c) = write_stdout_checked(sys, prog, &out, 1) {
            return c;
        }
    }
    finish_stdout(sys, prog, 0, 1)
}

fn parse_xargs_whitespace(input: &[u8], eof_str: Option<&[u8]>) -> Vec<Vec<u8>> {
    let mut tokens = Vec::new();
    let mut i = 0usize;
    while i < input.len() {
        while i < input.len() && input[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= input.len() {
            break;
        }
        let mut quoted = false;
        let mut tok = Vec::new();
        while i < input.len() && !input[i].is_ascii_whitespace() {
            let b = input[i];
            if b == b'\\' && i + 1 < input.len() {
                quoted = true;
                tok.push(input[i + 1]);
                i += 2;
            } else if b == b'\'' || b == b'"' {
                quoted = true;
                let q = b;
                i += 1;
                while i < input.len() && input[i] != q {
                    tok.push(input[i]);
                    i += 1;
                }
                if i < input.len() {
                    i += 1;
                }
            } else {
                tok.push(b);
                i += 1;
            }
        }
        if !quoted {
            if let Some(eof) = eof_str {
                if !eof.is_empty() && tok.as_slice() == eof {
                    break;
                }
            }
        }
        tokens.push(tok);
    }
    tokens
}

fn xargs_cmd_bytes(cmd: &[Vec<u8>]) -> usize {
    cmd.iter().map(|a| a.len() + 1).sum()
}

fn xargs_exec_one(
    sys: &mut dyn Sys,
    cmd: &[Vec<u8>],
    trace: bool,
    interactive: bool,
    status: &mut i32,
) {
    if trace || interactive {
        let mut line = Vec::new();
        for (idx, a) in cmd.iter().enumerate() {
            if idx > 0 {
                line.push(b' ');
            }
            line.extend_from_slice(a);
        }
        if interactive {
            line.extend_from_slice(b"?...");
            emit_stderr(sys, &line);
            let run_it = if let Ok(fd) = sys.open_file_read(b"/dev/tty") {
                let mut ans = [0u8; 64];
                let n = sys.read_fd(fd, &mut ans).unwrap_or(0);
                let _ = sys.close_fd(fd);
                n > 0 && matches!(ans[0], b'y' | b'Y')
            } else {
                false
            };
            if !run_it {
                return;
            }
        } else {
            line.push(b'\n');
            emit_stderr(sys, &line);
        }
    }
    let refs: Vec<&[u8]> = cmd.iter().map(|v| v.as_slice()).collect();
    if let TimeoutOutcome::Exited { code, .. } =
        sys.run_with_timeout(&cmd[0], &refs, None, None, 15, true, None, None)
    {
        if code != 0 {
            *status = 123;
        }
    } else {
        *status = 123;
    }
}

pub fn run_xargs(sys: &mut dyn Sys, args: &[&[u8]]) -> i32 {
    let prog = args.first().copied().unwrap_or(b"xargs");
    let mut null_mode = false;
    let mut delim: Option<u8> = None;
    let mut max_args: Option<usize> = None;
    let mut max_lines: Option<usize> = None;
    let mut max_chars: Option<usize> = None;
    let mut replace_str: Option<Vec<u8>> = None;
    let mut eof_str: Option<Vec<u8>> = None;
    let mut arg_file: Option<Vec<u8>> = None;
    let mut no_run_empty = false;
    let mut trace = false;
    let mut interactive = false;
    let mut exit_if_too_big = false;
    let mut show_limits = false;
    let mut i = 1usize;

    fn parse_err(sys: &mut dyn Sys, opt: &[u8]) -> i32 {
        let mut msg = b"xargs: unrecognized option '".to_vec();
        msg.extend_from_slice(opt);
        msg.extend_from_slice(b"'\nTry 'xargs --help' for more information.\n");
        emit_stderr(sys, &msg);
        1
    }
    fn missing_arg(sys: &mut dyn Sys, opt: &[u8]) -> i32 {
        let mut msg = b"xargs: option '".to_vec();
        msg.extend_from_slice(opt);
        msg.extend_from_slice(b"' requires an argument\nTry 'xargs --help' for more information.\n");
        emit_stderr(sys, &msg);
        1
    }

    while i < args.len() {
        let a = args[i];
        if a == b"--" {
            i += 1;
            break;
        }
        if a == b"--help" {
            if let Err(c) = write_stdout_checked(sys, prog, XARGS_HELP, 1) {
                return c;
            }
            return finish_stdout(sys, prog, 0, 1);
        }
        if a == b"--version" {
            if let Err(c) = write_stdout_checked(sys, prog, XARGS_VERSION, 1) {
                return c;
            }
            return finish_stdout(sys, prog, 0, 1);
        }
        if a == b"-0" || a == b"--null" {
            null_mode = true;
        } else if a == b"-r" || a == b"--no-run-if-empty" {
            no_run_empty = true;
        } else if a == b"-t" || a == b"--verbose" {
            trace = true;
        } else if a == b"-p" || a == b"--interactive" {
            interactive = true;
            trace = true;
        } else if a == b"-x" || a == b"--exit" {
            exit_if_too_big = true;
        } else if a == b"-o" || a == b"--open-tty" {
            // accepted
        } else if a == b"--show-limits" {
            show_limits = true;
        } else if a == b"--process-slot-var" {
            if i + 1 < args.len() {
                i += 1;
            } else {
                return missing_arg(sys, a);
            }
        } else if a.starts_with(b"--process-slot-var=") {
            // accepted
        } else if a == b"-a" || a == b"--arg-file" || a.starts_with(b"--arg-file=") {
            let val = if let Some(v) = a.strip_prefix(b"--arg-file=") {
                v
            } else if i + 1 < args.len() {
                i += 1;
                args[i]
            } else {
                return missing_arg(sys, a);
            };
            arg_file = Some(val.to_vec());
        } else if a == b"-E" {
            if i + 1 < args.len() {
                i += 1;
                eof_str = Some(args[i].to_vec());
            } else {
                return missing_arg(sys, a);
            }
        } else if a.starts_with(b"-E") {
            eof_str = Some(a[2..].to_vec());
        } else if a == b"--eof" {
            eof_str = None;
        } else if let Some(v) = a.strip_prefix(b"--eof=") {
            eof_str = if v.is_empty() { None } else { Some(v.to_vec()) };
        } else if a == b"-d" || a == b"--delimiter" || a.starts_with(b"--delimiter=") {
            let val = if let Some(v) = a.strip_prefix(b"--delimiter=") {
                v
            } else if i + 1 < args.len() {
                i += 1;
                args[i]
            } else {
                return missing_arg(sys, a);
            };
            if val == b"\\n" {
                delim = Some(b'\n');
            } else if val == b"\\t" {
                delim = Some(b'\t');
            } else if val == b"\\0" {
                delim = Some(0);
            } else if !val.is_empty() {
                delim = Some(val[0]);
            }
        } else if a == b"-n" || a == b"--max-args" || a.starts_with(b"--max-args=") {
            let val = if let Some(v) = a.strip_prefix(b"--max-args=") {
                v
            } else if i + 1 < args.len() {
                i += 1;
                args[i]
            } else {
                return missing_arg(sys, a);
            };
            let Some(n) = core::str::from_utf8(val).ok().and_then(|s| s.parse::<usize>().ok()).filter(|&n| n > 0) else {
                emit_stderr(sys, b"xargs: invalid number for -n\n");
                return 1;
            };
            max_args = Some(n);
            max_lines = None;
            replace_str = None;
        } else if a == b"-L" {
            if i + 1 >= args.len() {
                return missing_arg(sys, a);
            }
            i += 1;
            let Some(n) = core::str::from_utf8(args[i]).ok().and_then(|s| s.parse::<usize>().ok()).filter(|&n| n > 0) else {
                emit_stderr(sys, b"xargs: invalid number for -L\n");
                return 1;
            };
            max_lines = Some(n);
            max_args = None;
            replace_str = None;
        } else if a == b"--max-lines" {
            max_lines = Some(1);
            max_args = None;
            replace_str = None;
        } else if let Some(val) = a.strip_prefix(b"--max-lines=") {
            let n = if val.is_empty() {
                1
            } else {
                let Some(n) = core::str::from_utf8(val).ok().and_then(|s| s.parse::<usize>().ok()).filter(|&n| n > 0) else {
                    emit_stderr(sys, b"xargs: invalid number for --max-lines\n");
                    return 1;
                };
                n
            };
            max_lines = Some(n);
            max_args = None;
            replace_str = None;
        } else if a == b"-s" || a == b"--max-chars" || a.starts_with(b"--max-chars=") {
            let val = if let Some(v) = a.strip_prefix(b"--max-chars=") {
                v
            } else if i + 1 < args.len() {
                i += 1;
                args[i]
            } else {
                return missing_arg(sys, a);
            };
            let Some(n) = core::str::from_utf8(val).ok().and_then(|s| s.parse::<usize>().ok()).filter(|&n| n > 0) else {
                emit_stderr(sys, b"xargs: value for -s option should be >= 1\n");
                return 1;
            };
            max_chars = Some(n);
        } else if a == b"-P" || a == b"--max-procs" || a.starts_with(b"--max-procs=") {
            let val = if let Some(v) = a.strip_prefix(b"--max-procs=") {
                v
            } else if i + 1 < args.len() {
                i += 1;
                args[i]
            } else {
                return missing_arg(sys, a);
            };
            if core::str::from_utf8(val).ok().and_then(|s| s.parse::<usize>().ok()).is_none() {
                emit_stderr(sys, b"xargs: invalid number for -P\n");
                return 1;
            }
        } else if a == b"-I" {
            if i + 1 < args.len() {
                i += 1;
                replace_str = Some(args[i].to_vec());
            } else {
                return missing_arg(sys, a);
            }
            max_args = None;
            max_lines = None;
        } else if a == b"--replace" {
            replace_str = Some(b"{}".to_vec());
            max_args = None;
            max_lines = None;
        } else if let Some(v) = a.strip_prefix(b"--replace=") {
            replace_str = Some(if v.is_empty() { b"{}".to_vec() } else { v.to_vec() });
            max_args = None;
            max_lines = None;
        } else if a.starts_with(b"--") {
            return parse_err(sys, a);
        } else if a.starts_with(b"-") && a.len() > 1 {
            let mut k = 1usize;
            while k < a.len() {
                let ch = a[k];
                match ch {
                    b'0' => null_mode = true,
                    b'r' => no_run_empty = true,
                    b't' => trace = true,
                    b'p' => {
                        interactive = true;
                        trace = true;
                    }
                    b'x' => exit_if_too_big = true,
                    b'o' => {}
                    b'e' => {
                        eof_str = if k + 1 < a.len() { Some(a[k + 1..].to_vec()) } else { None };
                        break;
                    }
                    b'i' => {
                        let v = if k + 1 < a.len() { &a[k + 1..] } else { b"{}" };
                        replace_str = Some(if v.is_empty() { b"{}".to_vec() } else { v.to_vec() });
                        max_args = None;
                        max_lines = None;
                        break;
                    }
                    b'l' => {
                        let v = if k + 1 < a.len() { &a[k + 1..] } else { b"1" };
                        let Some(n) = core::str::from_utf8(v).ok().and_then(|s| s.parse::<usize>().ok()).filter(|&n| n > 0) else {
                            emit_stderr(sys, b"xargs: invalid number for -l\n");
                            return 1;
                        };
                        max_lines = Some(n);
                        max_args = None;
                        replace_str = None;
                        break;
                    }
                    b'd' | b'n' | b'L' | b'I' | b's' | b'P' | b'a' => {
                        let val = if k + 1 < a.len() {
                            &a[k + 1..]
                        } else if i + 1 < args.len() {
                            i += 1;
                            args[i]
                        } else {
                            return missing_arg(sys, a);
                        };
                        match ch {
                            b'd' => {
                                if !val.is_empty() {
                                    delim = Some(val[0]);
                                }
                            }
                            b'n' => {
                                let Some(n) = core::str::from_utf8(val).ok().and_then(|s| s.parse::<usize>().ok()).filter(|&n| n > 0) else {
                                    emit_stderr(sys, b"xargs: invalid number for -n\n");
                                    return 1;
                                };
                                max_args = Some(n);
                                max_lines = None;
                                replace_str = None;
                            }
                            b'L' => {
                                let Some(n) = core::str::from_utf8(val).ok().and_then(|s| s.parse::<usize>().ok()).filter(|&n| n > 0) else {
                                    emit_stderr(sys, b"xargs: invalid number for -L\n");
                                    return 1;
                                };
                                max_lines = Some(n);
                                max_args = None;
                                replace_str = None;
                            }
                            b'I' => {
                                replace_str = Some(val.to_vec());
                                max_args = None;
                                max_lines = None;
                            }
                            b's' => {
                                let Some(n) = core::str::from_utf8(val).ok().and_then(|s| s.parse::<usize>().ok()).filter(|&n| n > 0) else {
                                    emit_stderr(sys, b"xargs: value for -s option should be >= 1\n");
                                    return 1;
                                };
                                max_chars = Some(n);
                            }
                            b'a' => arg_file = Some(val.to_vec()),
                            b'P' => {
                                if core::str::from_utf8(val).ok().and_then(|s| s.parse::<usize>().ok()).is_none() {
                                    emit_stderr(sys, b"xargs: invalid number for -P\n");
                                    return 1;
                                }
                            }
                            _ => {}
                        }
                        break;
                    }
                    _ => return parse_err(sys, a),
                }
                k += 1;
            }
        } else {
            break;
        }
        i += 1;
    }

    if show_limits {
        let msg = format!(
            "Your environment variables take up 0 bytes\n\
             POSIX upper limit on argument length (this system): 2095104\n\
             POSIX smallest allowable upper limit on argument length (all systems): 4096\n\
             Maximum length of command we could actually use: 2091008\n\
             Size of command buffer we are actually using: {}\n",
            max_chars.unwrap_or(131072)
        );
        emit_stderr(sys, msg.as_bytes());
    }

    let cmd: Vec<Vec<u8>> = if i < args.len() {
        args[i..].iter().map(|s| s.to_vec()).collect()
    } else {
        alloc::vec![b"/bin/echo".to_vec()]
    };
    let input = match arg_file {
        Some(ref pf) if pf.as_slice() != b"-" => match sys.read_file(pf) {
            Ok(d) => d,
            Err(_) => return 1,
        },
        _ => match read_all_stdin(sys) {
            Ok(d) => d,
            Err(_) => return 1,
        },
    };

    let mut status = 0i32;
    let char_limit = max_chars.unwrap_or(usize::MAX);
    if let Some(rep) = replace_str {
        for raw_line in input.split(|&b| b == b'\n') {
            let mut line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
            while let Some(rest) = line.strip_prefix(b" ").or_else(|| line.strip_prefix(b"\t")) {
                line = rest;
            }
            if line.is_empty() {
                continue;
            }
            let mut argv_owned = Vec::with_capacity(cmd.len());
            for part in &cmd {
                let mut replaced = Vec::new();
                let mut k = 0usize;
                while k < part.len() {
                    if !rep.is_empty() && part[k..].starts_with(&rep) {
                        replaced.extend_from_slice(line);
                        k += rep.len();
                    } else {
                        replaced.push(part[k]);
                        k += 1;
                    }
                }
                argv_owned.push(replaced);
            }
            if xargs_cmd_bytes(&argv_owned) > char_limit {
                emit_stderr(sys, b"xargs: command line too long\n");
                return 1;
            }
            xargs_exec_one(sys, &argv_owned, trace, interactive, &mut status);
        }
        return finish_stdout(sys, prog, status, 1);
    }

    if let Some(ml) = max_lines {
        let mut lines_buf = Vec::new();
        let mut line_cnt = 0usize;
        let mut ran_any = false;
        for raw_line in input.split(|&b| b == b'\n') {
            let toks = parse_xargs_whitespace(raw_line, eof_str.as_deref());
            if toks.is_empty() {
                continue;
            }
            lines_buf.extend(toks);
            line_cnt += 1;
            if line_cnt >= ml {
                let mut argv_owned = cmd.clone();
                argv_owned.extend(lines_buf.drain(..));
                if xargs_cmd_bytes(&argv_owned) > char_limit {
                    emit_stderr(sys, b"xargs: command line too long\n");
                    return 1;
                }
                xargs_exec_one(sys, &argv_owned, trace, interactive, &mut status);
                ran_any = true;
                line_cnt = 0;
            }
        }
        if !lines_buf.is_empty() {
            let mut argv_owned = cmd.clone();
            argv_owned.extend(lines_buf);
            if xargs_cmd_bytes(&argv_owned) > char_limit {
                emit_stderr(sys, b"xargs: command line too long\n");
                return 1;
            }
            xargs_exec_one(sys, &argv_owned, trace, interactive, &mut status);
            ran_any = true;
        }
        if !ran_any && !no_run_empty {
            xargs_exec_one(sys, &cmd, trace, interactive, &mut status);
        }
        return finish_stdout(sys, prog, status, 1);
    }

    let items: Vec<Vec<u8>> = if null_mode || delim.is_some() {
        let d = if null_mode { 0 } else { delim.unwrap_or(0) };
        let mut v = Vec::new();
        let total = input.split(|&b| b == d).count();
        for (idx, slice) in input.split(|&b| b == d).enumerate() {
            if idx + 1 == total && slice.is_empty() {
                continue;
            }
            v.push(slice.to_vec());
        }
        v
    } else {
        parse_xargs_whitespace(&input, eof_str.as_deref())
    };

    if items.is_empty() {
        if !no_run_empty {
            xargs_exec_one(sys, &cmd, trace, interactive, &mut status);
        }
        return finish_stdout(sys, prog, status, 1);
    }

    let arg_limit = max_args.unwrap_or(items.len()).max(1);
    let mut batch: Vec<Vec<u8>> = cmd.clone();
    let mut batch_items = 0usize;
    let base_bytes = xargs_cmd_bytes(&cmd);
    let mut cur_bytes = base_bytes;
    for item in items {
        let add_bytes = item.len() + 1;
        if batch_items > 0 && (batch_items >= arg_limit || cur_bytes + add_bytes > char_limit) {
            if exit_if_too_big && max_args.is_some() && cur_bytes + add_bytes > char_limit {
                emit_stderr(sys, b"xargs: argument list too long\n");
                return 1;
            }
            xargs_exec_one(sys, &batch, trace, interactive, &mut status);
            batch = cmd.clone();
            batch_items = 0;
            cur_bytes = base_bytes;
        }
        if cur_bytes + add_bytes > char_limit {
            emit_stderr(sys, b"xargs: argument list too long\n");
            return 1;
        }
        batch.push(item);
        batch_items += 1;
        cur_bytes += add_bytes;
    }
    if batch_items > 0 {
        xargs_exec_one(sys, &batch, trace, interactive, &mut status);
    }
    finish_stdout(sys, prog, status, 1)
}

const DEFAULT_LOCATE_DB: &[u8] = b"/var/cache/locate/locatedb";

const LOCATE_SPECS: [OptSpec<'static>; 24] = [
    OptSpec { long: "database", short: Some(b'd'), arg_kind: OptArgKind::Required, val: b'd' as i32 },
    OptSpec { long: "existing", short: Some(b'e'), arg_kind: OptArgKind::None, val: b'e' as i32 },
    OptSpec { long: "non-existing", short: Some(b'E'), arg_kind: OptArgKind::None, val: b'E' as i32 },
    OptSpec { long: "ignore-case", short: Some(b'i'), arg_kind: OptArgKind::None, val: b'i' as i32 },
    OptSpec { long: "all", short: Some(b'A'), arg_kind: OptArgKind::None, val: b'A' as i32 },
    OptSpec { long: "null", short: Some(b'0'), arg_kind: OptArgKind::None, val: b'0' as i32 },
    OptSpec { long: "count", short: Some(b'c'), arg_kind: OptArgKind::None, val: b'c' as i32 },
    OptSpec { long: "wholename", short: Some(b'w'), arg_kind: OptArgKind::None, val: b'w' as i32 },
    OptSpec { long: "wholepath", short: None, arg_kind: OptArgKind::None, val: b'w' as i32 },
    OptSpec { long: "basename", short: Some(b'b'), arg_kind: OptArgKind::None, val: b'b' as i32 },
    OptSpec { long: "print", short: Some(b'p'), arg_kind: OptArgKind::None, val: b'p' as i32 },
    OptSpec { long: "stdio", short: Some(b's'), arg_kind: OptArgKind::None, val: b's' as i32 },
    OptSpec { long: "mmap", short: Some(b'm'), arg_kind: OptArgKind::None, val: b'm' as i32 },
    OptSpec { long: "limit", short: Some(b'l'), arg_kind: OptArgKind::Required, val: b'l' as i32 },
    OptSpec { long: "regex", short: Some(b'r'), arg_kind: OptArgKind::None, val: b'r' as i32 },
    OptSpec { long: "regexp", short: None, arg_kind: OptArgKind::None, val: b'r' as i32 },
    OptSpec { long: "regextype", short: None, arg_kind: OptArgKind::Required, val: 256 },
    OptSpec { long: "statistics", short: Some(b'S'), arg_kind: OptArgKind::None, val: b'S' as i32 },
    OptSpec { long: "follow", short: Some(b'L'), arg_kind: OptArgKind::None, val: b'L' as i32 },
    OptSpec { long: "nofollow", short: Some(b'P'), arg_kind: OptArgKind::None, val: b'P' as i32 },
    OptSpec { long: "", short: Some(b'H'), arg_kind: OptArgKind::None, val: b'H' as i32 },
    OptSpec { long: "max-database-age", short: None, arg_kind: OptArgKind::Required, val: 257 },
    OptSpec { long: "", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
    OptSpec { long: "", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'v' as i32 },
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum ExistenceCheck {
    Either,
    Existing,
    NonExisting,
}

fn parse_locate_regextype(name: &[u8]) -> Option<RegexSyntax> {
    match name {
        b"findutils-default" | b"emacs" => Some(RegexSyntax::GnuDefault),
        b"ed" | b"grep" | b"posix-basic" | b"posix-minimal-basic" | b"sed" => {
            Some(RegexSyntax::PosixBasic)
        }
        b"gnu-awk" | b"posix-awk" | b"awk" | b"posix-egrep" | b"egrep" | b"posix-extended" => {
            Some(RegexSyntax::PosixExtended)
        }
        _ => None,
    }
}

fn decode_locate_db(data: &[u8]) -> Option<(&'static str, Vec<Vec<u8>>)> {
    let mut entries = Vec::new();
    let (fmt_name, mut pos, first_raw) = if data.starts_with(b"\0LOCATE02\0") {
        ("GNU LOCATE02", 10usize, false)
    } else if data.len() >= 2 && data[1] == 0 && data[0].is_ascii_digit() {
        if data[0] > b'1' {
            return None;
        }
        ("slocate", 2usize, true)
    } else {
        return None;
    };

    let mut prev: Vec<u8> = Vec::new();
    let mut count: isize = 0;
    let mut first = first_raw;
    while pos < data.len() {
        let diff: isize = if first {
            first = false;
            0
        } else {
            let c = data[pos];
            pos += 1;
            if c == 0x80 {
                if pos + 2 > data.len() {
                    break;
                }
                let d = locate02_escape_unpack(data[pos], data[pos + 1]) as isize;
                pos += 2;
                d
            } else {
                (c as i8) as isize
            }
        };
        count += diff;
        let prefix_len = count.max(0) as usize;
        let start = pos;
        while pos < data.len() && data[pos] != 0 {
            pos += 1;
        }
        let mut cur = prev[..prefix_len.min(prev.len())].to_vec();
        cur.extend_from_slice(&data[start..pos]);
        if pos < data.len() {
            pos += 1;
        }
        prev = cur.clone();
        entries.push(cur);
    }
    Some((fmt_name, entries))
}

fn locate_match_pattern(
    pat: &[u8],
    compiled_re: Option<&CompiledRegex>,
    hay: &[u8],
    icase: bool,
) -> bool {
    if let Some(re) = compiled_re {
        return re.has_match(hay);
    }
    let has_glob = pat.iter().any(|&c| matches!(c, b'*' | b'?' | b'[' | b'\\'));
    if has_glob {
        if icase {
            let p_low: Vec<u8> = pat.iter().map(|b| b.to_ascii_lowercase()).collect();
            let h_low: Vec<u8> = hay.iter().map(|b| b.to_ascii_lowercase()).collect();
            fnmatch_noflags(&p_low, &h_low)
        } else {
            fnmatch_noflags(pat, hay)
        }
    } else if icase {
        if pat.is_empty() {
            return true;
        }
        let pat_l: Vec<u8> = pat.iter().map(|b| b.to_ascii_lowercase()).collect();
        hay.windows(pat_l.len())
            .any(|w| w.iter().zip(&pat_l).all(|(x, y)| x.to_ascii_lowercase() == *y))
    } else {
        pat.is_empty() || hay.windows(pat.len()).any(|w| w == pat)
    }
}

pub fn run_locate(sys: &mut dyn Sys, args: &[&[u8]]) -> i32 {
    let prog = args.first().copied().unwrap_or(b"locate");
    let parsed = match parse_getopt_long(
        prog,
        &args[1..],
        &LOCATE_SPECS,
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

    let mut icase = false;
    let mut basename_only = false;
    let mut regex_mode = false;
    let mut regex_syntax = RegexSyntax::GnuDefault;
    let mut count_only = false;
    let mut force_print = false;
    let mut stats = false;
    let mut op_and = false;
    let mut follow_symlinks = true;
    let mut existence = ExistenceCheck::Either;
    let mut limit: Option<usize> = None;
    let mut nul_sep = false;
    let mut max_db_age_days: u64 = 8;
    let mut user_db_spec: Option<Vec<u8>> = None;

    for ev in parsed.events {
        match ev {
            OptEvent::Help => {
                if let Err(c) = write_stdout_checked(sys, prog, LOCATE_HELP, 1) {
                    return c;
                }
                return finish_stdout(sys, prog, 0, 1);
            }
            OptEvent::Version => {
                if let Err(c) = write_stdout_checked(sys, prog, LOCATE_VERSION, 1) {
                    return c;
                }
                return finish_stdout(sys, prog, 0, 1);
            }
            OptEvent::Option { val, arg } => match val {
                104 => {
                    if let Err(c) = write_stdout_checked(sys, prog, LOCATE_HELP, 1) {
                        return c;
                    }
                    return finish_stdout(sys, prog, 0, 1);
                }
                118 => {
                    if let Err(c) = write_stdout_checked(sys, prog, LOCATE_VERSION, 1) {
                        return c;
                    }
                    return finish_stdout(sys, prog, 0, 1);
                }
                100 => user_db_spec = Some(arg.unwrap_or(b"").to_vec()),
                101 => existence = ExistenceCheck::Existing,
                69 => existence = ExistenceCheck::NonExisting,
                105 => icase = true,
                65 => op_and = true,
                48 => nul_sep = true,
                99 => count_only = true,
                119 => basename_only = false,
                98 => basename_only = true,
                112 => force_print = true,
                115 | 109 => {}
                108 => {
                    let s = arg.unwrap_or(b"");
                    let Some(n) = core::str::from_utf8(s).ok().and_then(|v| v.parse::<usize>().ok()) else {
                        let msg = format!(
                            "{}: invalid argument '{}' for '--limit'\n",
                            String::from_utf8_lossy(prog),
                            String::from_utf8_lossy(s)
                        );
                        emit_stderr(sys, msg.as_bytes());
                        return 1;
                    };
                    limit = Some(n);
                }
                114 => regex_mode = true,
                256 => {
                    let s = arg.unwrap_or(b"");
                    let Some(syn) = parse_locate_regextype(s) else {
                        let msg = format!(
                            "{}: Unknown regular expression type '{}'.\n",
                            String::from_utf8_lossy(prog),
                            String::from_utf8_lossy(s)
                        );
                        emit_stderr(sys, msg.as_bytes());
                        return 1;
                    };
                    regex_syntax = syn;
                }
                83 => stats = true,
                76 => follow_symlinks = true,
                80 | 72 => follow_symlinks = false,
                257 => {
                    let s = arg.unwrap_or(b"");
                    if s.is_empty() {
                        emit_stderr(
                            sys,
                            b"locate: The argument for option --max-database-age must not be empty\n",
                        );
                        return 1;
                    }
                    let Some(days) = core::str::from_utf8(s).ok().and_then(|v| v.parse::<u64>().ok()) else {
                        let msg = format!(
                            "{}: Invalid argument '{}' for option --max-database-age\n",
                            String::from_utf8_lossy(prog),
                            String::from_utf8_lossy(s)
                        );
                        emit_stderr(sys, msg.as_bytes());
                        return 1;
                    };
                    max_db_age_days = days;
                }
                _ => {}
            },
        }
    }

    let patterns = parsed.operands;
    if stats && patterns.is_empty() {
        limit = None;
    } else if !stats && !count_only && patterns.is_empty() {
        emit_stderr(sys, b"locate: pattern argument expected\n");
        emit_stderr(sys, LOCATE_HELP);
        return 1;
    }

    let db_spec = user_db_spec.or_else(|| sys.env_var(b"LOCATE_PATH"));
    let mut db_paths: Vec<Vec<u8>> = Vec::new();
    if let Some(spec) = db_spec {
        for part in spec.split(|&b| b == b':') {
            if part.is_empty() || part == b"." {
                db_paths.push(DEFAULT_LOCATE_DB.to_vec());
            } else {
                db_paths.push(part.to_vec());
            }
        }
    } else {
        db_paths.push(DEFAULT_LOCATE_DB.to_vec());
    }

    let mut compiled_res: Vec<CompiledRegex> = Vec::new();
    if regex_mode {
        for pat in &patterns {
            match compile_regex_icase(pat, regex_syntax, icase) {
                Ok(r) => compiled_res.push(r),
                Err(e) => {
                    let mut msg = prog.to_vec();
                    msg.extend_from_slice(b": ");
                    msg.extend_from_slice(e);
                    msg.push(b'\n');
                    emit_stderr(sys, &msg);
                    return 1;
                }
            }
        }
    }

    let should_print = force_print || (!count_only && !stats);
    let filtered = !patterns.is_empty() || existence != ExistenceCheck::Either;
    let mut matched = 0usize;
    let mut out = Vec::new();
    let mut did_stdin = false;

    'outer: for db in db_paths {
        if limit.is_some_and(|lim| matched >= lim) {
            break;
        }
        let (db_label, data) = if db.as_slice() == b"-" {
            if did_stdin {
                emit_stderr(
                    sys,
                    b"locate: warning: the locate database can only be read from stdin once.\n",
                );
                break;
            }
            did_stdin = true;
            let Ok(d) = read_all_stdin(sys) else {
                break;
            };
            (b"<stdin>".to_vec(), d)
        } else {
            if let (Ok(now), Ok(st)) = (sys.clock_realtime_sec(), sys.stat(&db, true)) {
                if now > st.mtime_sec {
                    let age_secs = (now - st.mtime_sec) as f64;
                    let warn_secs = (max_db_age_days as f64) * 86400.0;
                    if age_secs > warn_secs {
                        let msg = format!(
                            "{}: warning: database `{}' is more than {} days old (actual age is {:.1} days)\n",
                            String::from_utf8_lossy(prog),
                            String::from_utf8_lossy(&db),
                            max_db_age_days,
                            age_secs / 86400.0
                        );
                        emit_stderr(sys, msg.as_bytes());
                    }
                }
            }
            let Ok(d) = sys.read_file(&db) else {
                continue;
            };
            (db, d)
        };

        let Some((fmt_name, entries)) = decode_locate_db(&data) else {
            continue;
        };
        if stats {
            out.extend_from_slice(
                format!(
                    "Database {} is in the {fmt_name} format.\n",
                    String::from_utf8_lossy(&db_label)
                )
                .as_bytes(),
            );
        }

        let mut db_count = 0usize;
        let mut db_total_len = 0usize;
        let mut db_ws = 0usize;
        let mut db_nl = 0usize;
        let mut db_hb = 0usize;

        for entry in entries {
            if limit.is_some_and(|lim| matched >= lim) {
                break 'outer;
            }
            let hay = if basename_only {
                entry.rsplit(|&b| b == b'/').next().unwrap_or(entry.as_slice())
            } else {
                entry.as_slice()
            };
            let pat_ok = if patterns.is_empty() {
                true
            } else if op_and {
                patterns.iter().enumerate().all(|(idx, pat)| {
                    locate_match_pattern(pat, compiled_res.get(idx), hay, icase)
                })
            } else {
                patterns.iter().enumerate().any(|(idx, pat)| {
                    locate_match_pattern(pat, compiled_res.get(idx), hay, icase)
                })
            };
            if !pat_ok {
                continue;
            }
            let exist_ok = match existence {
                ExistenceCheck::Either => true,
                ExistenceCheck::Existing => sys.stat(&entry, follow_symlinks).is_ok(),
                ExistenceCheck::NonExisting => sys.stat(&entry, follow_symlinks).is_err(),
            };
            if !exist_ok {
                continue;
            }
            if stats {
                db_count += 1;
                db_total_len += entry.len();
                let mut has_ws = false;
                let mut has_nl = false;
                let mut has_hb = false;
                for &b in &entry {
                    if (b & 0x80) != 0 {
                        has_hb = true;
                    }
                    if b == b'\n' {
                        has_nl = true;
                        has_ws = true;
                    } else if b.is_ascii_whitespace() {
                        has_ws = true;
                    }
                }
                if has_ws {
                    db_ws += 1;
                }
                if has_nl {
                    db_nl += 1;
                }
                if has_hb {
                    db_hb += 1;
                }
            }
            matched += 1;
            if should_print {
                out.extend_from_slice(&entry);
                out.push(if nul_sep { 0 } else { b'\n' });
            }
        }

        if stats {
            let db_size = data.len();
            let unit = if db_size == 1 { "byte" } else { "bytes" };
            let label_kind = if filtered {
                "Matching Filenames"
            } else {
                "All Filenames"
            };
            out.extend_from_slice(
                format!(
                    "Locate database size: {db_size} {unit}\n\
                     {label_kind}: {db_count}\n\
                     File names have a cumulative length of {db_total_len} bytes.\n\
                     Of those file names,\n\
                     \n\t{db_ws} contain whitespace, \
                     \n\t{db_nl} contain newline characters, \
                     \n\tand {db_hb} contain characters with the high bit set.\n"
                )
                .as_bytes(),
            );
            if patterns.is_empty() {
                if filtered {
                    out.extend_from_slice(
                        b"Some filenames may have been filtered out, so we cannot compute the compression ratio.\n",
                    );
                } else if db_total_len > 0 {
                    let ratio = 100.0 * ((db_total_len as f64) - (db_size as f64))
                        / (db_total_len as f64);
                    out.extend_from_slice(
                        format!("Compression ratio {ratio:.2}% (higher is better)\n").as_bytes(),
                    );
                } else {
                    out.extend_from_slice(b"Compression ratio is undefined\n");
                }
            }
            out.push(b'\n');
        }
    }

    if count_only {
        out.extend_from_slice(format!("{matched}\n").as_bytes());
    }
    if !out.is_empty() {
        if let Err(c) = write_stdout_checked(sys, prog, &out, 1) {
            return c;
        }
    }
    let exit_ok = matched > 0 || limit == Some(0) || stats;
    finish_stdout(sys, prog, i32::from(!exit_ok), 1)
}

fn walk_updatedb(sys: &dyn Sys, path: &[u8], prune: &[Vec<u8>], list: &mut Vec<Vec<u8>>) {
    if prune.iter().any(|p| p == path) {
        return;
    }
    list.push(path.to_vec());
    if let Ok(FileKind::Dir) = sys.lstat_kind(path) {
        if let Ok(entries) = sys.read_dir(path) {
            for (name, _) in entries {
                if name == b"." || name == b".." {
                    continue;
                }
                let mut child = path.to_vec();
                if !child.ends_with(b"/") {
                    child.push(b'/');
                }
                child.extend_from_slice(&name);
                walk_updatedb(sys, &child, prune, list);
            }
        }
    }
}

pub fn run_updatedb(sys: &mut dyn Sys, args: &[&[u8]]) -> i32 {
    let prog = args.first().copied().unwrap_or(b"updatedb");
    let mut localpaths: Vec<Vec<u8>> = alloc::vec![b"/".to_vec()];
    let mut netpaths: Vec<Vec<u8>> = Vec::new();
    let mut prunepaths: Vec<Vec<u8>> = Vec::new();
    let mut output_path: Vec<u8> = b"/var/cache/locate/locatedb".to_vec();
    let mut slocate_fmt = false;

    let mut idx = 1usize;
    while idx < args.len() {
        let a = args[idx];
        idx += 1;
        if a == b"--help" {
            let text = String::from_utf8_lossy(UPDATEDB_HELP).replacen(
                "Usage: updatedb ",
                &format!("Usage: {} ", String::from_utf8_lossy(prog)),
                1,
            );
            if let Err(c) = write_stdout_checked(sys, prog, text.as_bytes(), 1) {
                return c;
            }
            return finish_stdout(sys, prog, 0, 1);
        }
        if a == b"--version" {
            if let Err(c) = write_stdout_checked(sys, prog, UPDATEDB_VERSION, 1) {
                return c;
            }
            return finish_stdout(sys, prog, 0, 1);
        }
        let split_opt = |name: &[u8]| -> Option<Vec<u8>> {
            if let Some(rest) = a.strip_prefix(name) {
                if let Some(v) = rest.strip_prefix(b"=") {
                    return Some(v.to_vec());
                }
            }
            None
        };
        let take_opt = |name: &[u8], i: &mut usize| -> Option<Result<Vec<u8>, ()>> {
            if let Some(v) = split_opt(name) {
                return Some(Ok(v));
            }
            if a == name {
                if *i < args.len() {
                    let v = args[*i].to_vec();
                    *i += 1;
                    return Some(Ok(v));
                }
                return Some(Err(()));
            }
            None
        };
        if let Some(res) = take_opt(b"--localpaths", &mut idx) {
            let Ok(v) = res else { return 1; };
            localpaths = v
                .split(|&b| b == b' ')
                .filter(|s| !s.is_empty())
                .map(|s| s.to_vec())
                .collect();
        } else if let Some(res) = take_opt(b"--netpaths", &mut idx) {
            let Ok(v) = res else { return 1; };
            netpaths = v
                .split(|&b| b == b' ')
                .filter(|s| !s.is_empty())
                .map(|s| s.to_vec())
                .collect();
        } else if let Some(res) = take_opt(b"--prunepaths", &mut idx) {
            let Ok(v) = res else { return 1; };
            prunepaths = v
                .split(|&b| b == b' ')
                .filter(|s| !s.is_empty())
                .map(|s| s.to_vec())
                .collect();
        } else if let Some(res) = take_opt(b"--output", &mut idx) {
            let Ok(v) = res else { return 1; };
            output_path = v;
        } else if let Some(res) = take_opt(b"--dbformat", &mut idx) {
            let Ok(v) = res else { return 1; };
            if v.is_empty() || v == b"LOCATE02" {
                slocate_fmt = false;
            } else if v == b"slocate" {
                slocate_fmt = true;
            } else {
                let msg = format!(
                    "Unsupported locate database format {}: Supported formats are:\nLOCATE02, slocate\n",
                    String::from_utf8_lossy(&v)
                );
                emit_stderr(sys, msg.as_bytes());
                return 1;
            }
        } else if let Some(res) = take_opt(b"--findoptions", &mut idx)
            .or_else(|| take_opt(b"--prunefs", &mut idx))
            .or_else(|| take_opt(b"--localuser", &mut idx))
            .or_else(|| take_opt(b"--netuser", &mut idx))
            .or_else(|| take_opt(b"--changecwd", &mut idx))
        {
            if res.is_err() {
                return 1;
            }
        } else if a.starts_with(b"-") {
            let mut msg = b"updatedb: invalid option ".to_vec();
            msg.extend_from_slice(a);
            msg.extend_from_slice(b"\nTry '");
            msg.extend_from_slice(prog);
            msg.extend_from_slice(b" --help' for more information.\n");
            emit_stderr(sys, &msg);
            return 1;
        }
    }

    let mut entries = Vec::new();
    for root in localpaths.into_iter().chain(netpaths.into_iter()) {
        walk_updatedb(sys, &root, &prunepaths, &mut entries);
    }
    entries.sort();
    entries.dedup();

    let mut db = if slocate_fmt {
        b"0\0".to_vec()
    } else {
        b"\0LOCATE02\0".to_vec()
    };
    let mut prev: Vec<u8> = Vec::new();
    let mut prev_count: isize = 0;
    let mut first = slocate_fmt;
    for path in entries {
        let prefix = prev
            .iter()
            .zip(path.iter())
            .take_while(|(x, y)| x == y)
            .count();
        if first {
            first = false;
            prev_count = 0;
        } else {
            let diff = (prefix as isize) - prev_count;
            prev_count = prefix as isize;
            let diff16 = diff as i16;
            if locate02_is_single_byte(diff16) {
                db.push((diff16 as i8) as u8);
            } else {
                db.push(0x80);
                db.push(locate02_escape_hi(diff16));
                db.push(locate02_escape_lo(diff16));
            }
        }
        db.extend_from_slice(&path[prefix..]);
        db.push(0);
        prev = path;
    }

    match sys.open_create_mode(&output_path, 0o644, true, false) {
        Ok(fd) => {
            let wr = sys.write_fd(fd, &db);
            let _ = sys.close_fd(fd);
            if wr.is_err() {
                return 1;
            }
        }
        Err(_) => return 1,
    }
    0
}

pub fn run_find_applet(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut argv = Vec::with_capacity(args.len() + 1);
    argv.push(program_name);
    argv.extend_from_slice(args);
    run_find(sys, &argv)
}

pub fn run_xargs_applet(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut argv = Vec::with_capacity(args.len() + 1);
    argv.push(program_name);
    argv.extend_from_slice(args);
    run_xargs(sys, &argv)
}

pub fn run_locate_applet(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut argv = Vec::with_capacity(args.len() + 1);
    argv.push(program_name);
    argv.extend_from_slice(args);
    run_locate(sys, &argv)
}

pub fn run_updatedb_applet(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut argv = Vec::with_capacity(args.len() + 1);
    argv.push(program_name);
    argv.extend_from_slice(args);
    run_updatedb(sys, &argv)
}
