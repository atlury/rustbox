//! Comparison, three-way reports and unified patch application.
use super::{Occ, Options, Regs, stream, write_fd};
use alloc::{format, string::String, vec::Vec};
use diffy::{DiffOptions, HunkRange, Line};

fn load(file: &stream::Operand) -> Result<Vec<u8>, String> {
    let reader = file.open()?;
    let mut data = Vec::new();
    let mut buf = [0; 8192];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            return Ok(data);
        }
        if data.len() + n > 16 << 20 {
            return Err("input exceeds 16 MiB".into());
        }
        data.extend_from_slice(&buf[..n]);
    }
}

fn range(r: HunkRange) -> String {
    if r.len() < 2 {
        format!("{}", r.start())
    } else {
        format!("{},{}", r.start(), r.end() - 1)
    }
}

fn emit(prefix: &[u8], line: &[u8]) -> Result<(), String> {
    write_fd(1, prefix)?;
    write_fd(1, line)?;
    if !line.ends_with(b"\n") {
        write_fd(1, b"\n\\ No newline at end of file\n")?;
    }
    Ok(())
}

pub(super) fn execute(mut args: &[&[u8]]) -> Result<i32, String> {
    let opts = Options::default();
    let mut ignore = Vec::new();
    let flags = args;
    let (mut recursive, mut absent) = (false, false);
    let mut brief = false;
    let mut context = None;
    let mut labels = Vec::new();
    while let Some((&arg, rest)) = args.split_first() {
        match arg {
            b"--" => {
                args = rest;
                break;
            }
            b"--recursive" => recursive = true,
            b"--new-file" => absent = true,
            b"--unified" => context = Some(3),
            _ if arg.starts_with(b"-")
                && arg.len() > 1
                && arg[1..].iter().all(|b| b"ruNq".contains(b)) =>
            {
                recursive |= arg.contains(&b'r');
                absent |= arg.contains(&b'N');
                brief |= arg.contains(&b'q');
                if arg.contains(&b'u') {
                    context = Some(3);
                }
            }
            b"-U" | b"--label" | b"-L" => {
                let (&v, tail) = rest.split_first().ok_or("missing argument")?;
                if arg == b"-U" {
                    context = Some(number(v)?);
                } else {
                    labels.push(v);
                }
                args = tail;
                continue;
            }
            _ if arg.starts_with(b"-U") => context = Some(number(&arg[2..])?),
            b"-q" | b"--brief" => brief = true,
            b"-I" | b"--ignore-matching-lines" => {
                let (&expr, tail) = rest.split_first().ok_or("missing pattern")?;
                ignore.push(opts.compile(expr)?);
                args = tail;
                continue;
            }
            _ if arg.starts_with(b"-I") => ignore.push(opts.compile(&arg[2..])?),
            _ if arg.starts_with(b"-") && arg != b"-" => return Err("unsupported option".into()),
            _ => break,
        }
        args = rest;
    }
    let [a, b] = args else {
        return Err("expected two files".into());
    };
    if context.is_some_and(|n| n > 1 << 18)
        || labels.len() > 2
        || context.is_some() && !ignore.is_empty()
    {
        return Err("unsupported context or option combination".into());
    }
    if recursive && (!labels.is_empty() || !ignore.is_empty()) {
        return Err("recursive labels and filters unsupported".into());
    }
    let mut compare =
        |a: &[u8], b: &[u8], left: Vec<u8>, right: Vec<u8>, missing: Option<usize>| {
            if left == right {
                return Ok(0);
            }
            let binary = left.contains(&0) || right.contains(&0);
            let report = || {
                for s in [
                    if brief {
                        b"Files ".as_slice()
                    } else {
                        b"Binary files "
                    },
                    a,
                    b" and ",
                    b,
                    b" differ\n",
                ] {
                    write_fd(1, s)?;
                }
                Ok(1)
            };
            if binary || (brief && ignore.is_empty()) {
                return report();
            }
            for data in [&left, &right] {
                if data.split_inclusive(|&b| b == b'\n').nth(1 << 18).is_some() {
                    return Err("too many lines".into());
                }
            }
            let (mut occ, mut regs) = (Occ::new(), Regs::new());
            let mut status = 0;
            let patch = DiffOptions::new()
                .set_context_len(context.unwrap_or(0))
                .create_patch_bytes(&left, &right);
            if context.is_some() {
                for (i, prefix) in [b"--- ", b"+++ "].iter().enumerate() {
                    let name = if Some(i) == missing {
                        b"/dev/null".as_slice()
                    } else {
                        labels.get(i).copied().unwrap_or([a, b][i])
                    };
                    if name.iter().any(|b| matches!(*b, b'\r' | b'\n' | b'\t')) {
                        return Err("invalid patch label".into());
                    }
                    write_fd(1, *prefix)?;
                    if labels.get(i).is_some() {
                        write_fd(1, name)?;
                    } else {
                        write_fd(1, &diffy::quote_path(name))?;
                    }
                    write_fd(1, b"\n")?;
                }
                for h in patch.hunks() {
                    write_fd(
                        1,
                        format!("@@ -{} +{} @@\n", h.old_range(), h.new_range()).as_bytes(),
                    )?;
                    for line in h.lines() {
                        match line {
                            Line::Context(l) => emit(b" ", l)?,
                            Line::Delete(l) => emit(b"-", l)?,
                            Line::Insert(l) => emit(b"+", l)?,
                        }
                    }
                }
                return Ok(1);
            }
            for hunk in patch.hunks() {
                let (old, new) = (hunk.old_range(), hunk.new_range());
                // -I suppresses a whole change only when every affected line matches.
                if hunk.lines().iter().all(|line| {
                    let line = match line {
                        Line::Context(_) => return true,
                        Line::Insert(s) | Line::Delete(s) => s,
                    };
                    let line = line.strip_suffix(b"\n").unwrap_or(line);
                    ignore
                        .iter_mut()
                        .any(|pat| opts.find(pat, line, 0, &mut occ, &mut regs).is_some())
                }) {
                    continue;
                }
                if brief {
                    return report();
                }
                status = 1;
                let op = if old.is_empty() {
                    'a'
                } else if new.is_empty() {
                    'd'
                } else {
                    'c'
                };
                write_fd(1, format!("{}{op}{}\n", range(old), range(new)).as_bytes())?;
                let mut separator = op == 'c';
                for line in hunk.lines() {
                    match line {
                        Line::Delete(s) => emit(b"< ", s)?,
                        Line::Insert(s) => {
                            if separator {
                                write_fd(1, b"---\n")?;
                                separator = false;
                            }
                            emit(b"> ", s)?;
                        }
                        Line::Context(_) => return Err("unexpected context".into()),
                    }
                }
            }
            Ok(status)
        };
    if recursive {
        use stream::SearchInput::{Directory, File};
        let (_, inputs, roots) = stream::search_inputs(&[], args, true)?;
        match inputs.as_slice() {
            [Directory(_), Directory(_)] => {
                return tree(
                    &roots,
                    [a, b],
                    absent,
                    if brief {
                        None
                    } else {
                        Some(&flags[..flags.len() - 2])
                    },
                    compare,
                );
            }
            [File(x), File(y)] => return compare(a, b, load(x)?, load(y)?, None),
            _ => return Err("expected two files or two directories".into()),
        }
    }
    if absent {
        return Err("new-file mode requires recursive comparison".into());
    }
    let inputs = stream::confine(args)?;
    if *a == b"-" && a == b {
        return Ok(0);
    }
    compare(a, b, load(&inputs[0])?, load(&inputs[1])?, None)
}

fn join(dir: &[u8], leaf: &[u8]) -> Vec<u8> {
    let mut result = dir.to_vec();
    if !dir.is_empty() && !dir.ends_with(b"/") {
        result.push(b'/');
    }
    result.extend_from_slice(leaf);
    result
}

fn tree(
    roots: &stream::SearchRoots,
    names: [&[u8]; 2],
    absent: bool,
    flags: Option<&[&[u8]]>,
    mut compare: impl FnMut(&[u8], &[u8], Vec<u8>, Vec<u8>, Option<usize>) -> Result<i32, String>,
) -> Result<i32, String> {
    let mut pending = alloc::vec![(Vec::new(), [Some(true); 2])];
    let mut status = 0;
    while let Some((rel, kinds)) = pending.pop() {
        let missing = kinds.iter().position(Option::is_none);
        if !absent && let Some(i) = missing {
            let split = rel.iter().rposition(|&b| b == b'/');
            let (parent, leaf) = match split {
                Some(n) => (join(names[1 - i], &rel[..n]), &rel[n + 1..]),
                None => (names[1 - i].to_vec(), rel.as_slice()),
            };
            for part in [b"Only in ".as_slice(), &parent, b": ", leaf, b"\n"] {
                write_fd(1, part)?;
            }
            status = 1;
            continue;
        }
        if kinds.contains(&Some(true)) {
            if kinds.contains(&Some(false)) {
                return Err("file and directory types differ".into());
            }
            let mut entries = alloc::collections::BTreeMap::new();
            for i in 0..2 {
                if kinds[i].is_none() {
                    continue;
                }
                for (name, dir) in roots.children(i, if rel.is_empty() { b"." } else { &rel })? {
                    entries.entry(name).or_insert([None; 2])[i] = Some(dir);
                }
            }
            pending.extend(
                entries
                    .into_iter()
                    .rev()
                    .map(|(leaf, kind)| (join(&rel, &leaf), kind)),
            );
            continue;
        }
        let read = |i| {
            if missing == Some(i) {
                Ok(Vec::new())
            } else {
                load(&roots.regular(i, &rel)?)
            }
        };
        let (left, right) = (read(0)?, read(1)?);
        if left == right {
            continue;
        }
        let [a, b] = names.map(|n| join(n, &rel));
        if let Some(flags) = flags {
            write_fd(1, b"diff")?;
            for s in flags.iter().copied().chain([a.as_slice(), b.as_slice()]) {
                write_fd(1, b" ")?;
                write_fd(1, &diffy::quote_path(s))?;
            }
            write_fd(1, b"\n")?;
        }
        status |= compare(&a, &b, left, right, missing)?;
    }
    Ok(status)
}

fn number(raw: &[u8]) -> Result<usize, String> {
    core::str::from_utf8(raw)
        .ok()
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| "expected a nonnegative integer".into())
}
fn fill(reader: &stream::Reader, mut out: &mut [u8]) -> Result<usize, String> {
    let len = out.len();
    while !out.is_empty() {
        let n = reader.read(out)?;
        if n == 0 {
            break;
        }
        out = &mut out[n..];
    }
    Ok(len - out.len())
}
pub(super) fn cmp(mut args: &[&[u8]]) -> Result<i32, String> {
    let (mut quiet, mut list) = (false, false);
    let mut limit = usize::MAX;
    let mut skip = [0; 2];
    while let Some((&arg, rest)) = args.split_first() {
        match arg {
            b"--" => {
                args = rest;
                break;
            }
            b"-s" | b"--silent" | b"--quiet" => quiet = true,
            b"-l" | b"--verbose" => list = true,
            _ if arg.starts_with(b"-n") || arg.starts_with(b"-i") => {
                let (value, tail) = if arg.len() == 2 {
                    let (&v, tail) = rest.split_first().ok_or("missing argument")?;
                    (v, tail)
                } else {
                    (&arg[2..], rest)
                };
                if arg[1] == b'n' {
                    limit = number(value)?;
                } else {
                    let mut parts = value.splitn(2, |&b| b == b':');
                    skip[0] = number(parts.next().unwrap())?;
                    skip[1] = parts.next().map(number).transpose()?.unwrap_or(skip[0]);
                }
                args = tail;
                continue;
            }
            _ if arg.starts_with(b"-") && arg != b"-" => return Err("unsupported cmp option".into()),
            _ => break,
        }
        args = rest;
    }
    if args.is_empty() || args.len() > 4 || quiet && list {
        return Err("usage: cmp [-s|-l] [-n N] [-i N[:M]] FILE [FILE [SKIP1 [SKIP2]]]".into());
    }
    for (i, v) in args.iter().skip(2).enumerate() {
        skip[i] = number(v)?;
    }
    let names = [args[0], args.get(1).copied().unwrap_or(b"-")];
    let files = stream::confine(&names)?;
    let readers = match (files[0].open(), files[1].open()) {
        (Ok(a), Ok(b)) => [a, b],
        _ if quiet => return Ok(2),
        (Err(e), _) | (_, Err(e)) => return Err(e),
    };
    if names == [b"-", b"-"] {
        return Ok(0);
    }
    let mut a = [0; 8192];
    let mut b = [0; 8192];
    for (r, mut n) in readers.iter().zip(skip) {
        while n > 0 {
            let size = n.min(a.len());
            if fill(r, &mut a[..size])? < size {
                break;
            }
            n -= size;
        }
    }
    let (mut pos, mut line, mut result) = (0, 1usize, 0);
    let digits = files
        .iter()
        .filter_map(|f| f.regular_size().ok().flatten())
        .min()
        .unwrap_or(0)
        .min(limit as u64)
        .checked_ilog10()
        .unwrap_or(0) as usize
        + 1;
    while pos < limit {
        let size = (limit - pos).min(a.len());
        let x = fill(&readers[0], &mut a[..size])?;
        let y = fill(&readers[1], &mut b[..size])?;
        let n = x.min(y);
        if a[..n] != b[..n] {
            if quiet {
                return Ok(1);
            }
            for i in 0..n {
                if a[i] == b[i] {
                    continue;
                }
                let byte = pos + i + 1;
                if !list {
                    line += a[..i].iter().filter(|&&c| c == b'\n').count();
                    for part in [
                        names[0],
                        b" ",
                        names[1],
                        format!(" differ: char {byte}, line {line}\n").as_bytes(),
                    ] {
                        write_fd(1, part)?;
                    }
                    return Ok(1);
                }
                write_fd(1, format!("{byte:digits$} {:3o} {:3o}\n", a[i], b[i]).as_bytes())?;
                result = 1;
            }
        }
        pos += n;
        if x != y {
            if !quiet {
                for part in [
                    b"cmp: EOF on ".as_slice(),
                    names[usize::from(x > y)],
                    format!(" after byte {pos}\n").as_bytes(),
                ] {
                    write_fd(2, part)?;
                }
            }
            return Ok(1);
        }
        if n < size {
            break;
        }
        if !quiet && !list {
            line += a[..n].iter().filter(|&&c| c == b'\n').count();
        }
    }
    Ok(result)
}

pub(super) fn patch(mut args: &[&[u8]]) -> Result<i32, String> {
    let (mut dry, mut quiet, mut reverse) = (false, false, false);
    let (mut input, mut output, mut strip) = (None, None, None);
    while let Some((&arg, rest)) = args.split_first() {
        match arg {
            b"--" => {
                args = rest;
                break;
            }
            b"--dry-run" => dry = true,
            b"-s" | b"--quiet" | b"--silent" => quiet = true,
            b"-R" | b"--reverse" => reverse = true,
            b"-u" | b"--unified" | b"-t" | b"--batch" => {}
            b"-p" | b"--strip" | b"-i" | b"--input" | b"-o" | b"--output" => {
                let (&v, tail) = rest.split_first().ok_or("missing argument")?;
                match arg {
                    b"-p" | b"--strip" => strip = Some(number(v)?),
                    b"-i" | b"--input" => input = Some(v),
                    _ => output = Some(v),
                }
                args = tail;
                continue;
            }
            _ if arg.starts_with(b"-p") => strip = Some(number(&arg[2..])?),
            _ if arg.starts_with(b"-") => return Err("unsupported patch option".into()),
            _ => break,
        }
        args = rest;
    }
    if args.len() > 2 || args.len() == 2 && input.is_some() {
        return Err("expected [FILE [PATCH]]".into());
    }
    let data = load(&stream::Operand::explicit(
        input.or(args.get(1).copied()).unwrap_or(b"-"),
    ))?;
    if args.is_empty() && output.is_none() {
        return patch_tree(&data, dry, quiet, reverse, strip);
    }
    let parsed = diffy::Patch::single_bytes(&data).ok_or("expected one complete unified patch")?;
    let reversed;
    let change = if reverse {
        reversed = parsed.reverse();
        &reversed
    } else {
        &parsed
    };
    if [change.original(), change.modified()].contains(&Some(b"/dev/null".as_slice())) {
        return Err("file creation and deletion unsupported".into());
    }
    let name = match args.first() {
        Some(&path) => path,
        None => {
            let leaf = patch_name(change.original(), strip)?;
            if leaf.contains(&b'/') {
                return Err("supply an explicit input for nested -o".into());
            }
            leaf
        }
    };
    let out = output.unwrap_or(name);
    let apply =
        |base: &[u8]| diffy::apply_bytes(base, change).map_err(|_| String::from("hunk failed"));
    let result = if dry || out == b"-" {
        let files = stream::confine(&[name])?;
        apply(&load(&files[0])?).and_then(|v| if dry { Ok(()) } else { write_fd(1, &v) })
    } else {
        rustbox_sys::rewrite::file(name, out, false, |base, _| {
            apply(base).map(|data| (data, false))
        })
    };
    match result {
        Err(e) if e == "hunk failed" => {
            write_fd(2, b"patch: hunk failed\n")?;
            Ok(1)
        }
        Err(e) => Err(e),
        Ok(()) => {
            if !quiet && out != b"-" {
                write_fd(
                    1,
                    if dry {
                        b"checking file "
                    } else {
                        b"patching file "
                    },
                )?;
                write_fd(1, name)?;
                write_fd(1, b"\n")?;
            }
            Ok(0)
        }
    }
}

fn patch_name(raw: Option<&[u8]>, strip: Option<usize>) -> Result<&[u8], String> {
    let raw = raw.ok_or("missing patch header")?;
    if raw.starts_with(b"/")
        || raw
            .split(|&c| c == b'/')
            .any(|s| s == b".." || s.is_empty())
    {
        return Err("invalid patch path".into());
    }
    let mut rest = raw;
    if let Some(n) = strip {
        for _ in 0..n {
            let pos = rest
                .iter()
                .position(|&c| c == b'/')
                .ok_or("too few path components")?;
            rest = &rest[pos + 1..];
        }
    } else if let Some(i) = rest.iter().rposition(|&c| c == b'/') {
        rest = &rest[i + 1..];
    }
    if matches!(rest, b"" | b".") {
        return Err("invalid patch filename".into());
    }
    Ok(rest)
}

fn patch_tree(
    mut data: &[u8],
    dry: bool,
    quiet: bool,
    reverse: bool,
    strip: Option<usize>,
) -> Result<i32, String> {
    use rustbox_sys::rewrite::{Change, patch_files};
    let mut parsed = Vec::new();
    let mut epochs = Vec::new();
    while !data.is_empty() {
        // Only consume recognised unified diff metadata between changes.
        while !data.starts_with(b"--- ") {
            let end = data
                .iter()
                .position(|&b| b == b'\n')
                .ok_or("incomplete patch header")?
                + 1;
            let line = &data[..end];
            if !(line.starts_with(b"diff ")
                || line.starts_with(b"index ")
                || line.starts_with(b"Index: ")
                || line.starts_with(b"====")
                || line == b"new file mode 100644\n"
                || line.starts_with(b"deleted file mode ")
                || line == b"\n")
            {
                return Err("unsupported patch metadata".into());
            }
            data = &data[end..];
        }
        let (patch, rest) = diffy::Patch::prefix_bytes(data).ok_or("invalid unified patch")?;
        // GNU diff -N in UTC represents a missing file by an epoch label.
        // Require an empty range on that side as well as the timestamp.
        let mut headers = data.split(|&b| b == b'\n');
        let mut epoch = || {
            headers.next().is_some_and(|s| {
                s.ends_with(b"\t1970-01-01 00:00:00.000000000 +0000")
                    || s.ends_with(b"\t1970-01-01 00:00:00 +0000")
            })
        };
        let (old, new) = (epoch(), epoch());
        epochs.push(if reverse { (new, old) } else { (old, new) });
        parsed.push(patch);
        data = rest;
    }
    if parsed.is_empty() {
        return Err("empty patch".into());
    }
    let reversed;
    let changes = if reverse {
        reversed = parsed.iter().map(diffy::Patch::reverse).collect::<Vec<_>>();
        &reversed
    } else {
        &parsed
    };
    let null = Some(b"/dev/null".as_slice());
    let mut files = Vec::new();
    for (patch, (old, new)) in changes.iter().zip(epochs) {
        let (a, b) = (patch.original(), patch.modified());
        let create = a == null || old && patch.hunks().iter().all(|h| h.old_range().is_empty());
        let delete = b == null || new && patch.hunks().iter().all(|h| h.new_range().is_empty());
        if create && delete {
            return Err("both patch endpoints absent".into());
        }
        files.push(if create {
            (patch_name(b, strip)?, Change::Create)
        } else if delete {
            (patch_name(a, strip)?, Change::Delete)
        } else {
            let name = patch_name(a, strip)?;
            patch_name(b, strip)?;
            (name, Change::Replace)
        });
    }
    match patch_files(&files, dry, |i, base| {
        diffy::apply_bytes(base, &changes[i]).map_err(|_| String::from("hunk failed"))
    }) {
        Err(e) if e == "hunk failed" => {
            write_fd(2, b"patch: hunk failed\n")?;
            return Ok(1);
        }
        result => result?,
    }
    if !quiet {
        for (name, _) in files {
            write_fd(
                1,
                if dry {
                    b"checking file "
                } else {
                    b"patching file "
                },
            )?;
            write_fd(1, name)?;
            write_fd(1, b"\n")?;
        }
    }
    Ok(0)
}

fn offset(r: HunkRange) -> usize {
    r.start() - usize::from(!r.is_empty())
}
fn lines(data: &[u8]) -> Vec<&[u8]> {
    data.split_inclusive(|&c| c == b'\n').collect()
}
fn texts(names: &[&[u8]]) -> Result<Vec<Vec<u8>>, String> {
    if names.iter().filter(|&&s| s == b"-").count() > 1 {
        return Err("multiple stdin operands".into());
    }
    stream::confine(names)?
        .iter()
        .map(|f| {
            let v = load(f)?;
            if v.contains(&0) || v.split_inclusive(|&c| c == b'\n').nth(1 << 18).is_some() {
                return Err("expected text within line budget".into());
            }
            Ok(v)
        })
        .collect()
}

pub(super) fn sdiff(mut args: &[&[u8]]) -> Result<i32, String> {
    let (mut width, mut expand, mut suppress) = (130usize, false, false);
    while let Some((&arg, rest)) = args.split_first() {
        if arg == b"--" {
            args = rest;
            break;
        }
        if !arg.starts_with(b"-") || arg == b"-" {
            break;
        }
        args = rest;
        match arg {
            b"--suppress-common-lines" => suppress = true,
            b"--expand-tabs" => expand = true,
            _ => {
                for (i, &opt) in arg.iter().enumerate().skip(1) {
                    match opt {
                        b's' => suppress = true,
                        b't' => expand = true,
                        b'w' => {
                            width = if i + 1 < arg.len() {
                                number(&arg[i + 1..])?
                            } else {
                                let (&v, tail) = args.split_first().ok_or("missing width")?;
                                args = tail;
                                number(v)?
                            };
                            break;
                        }
                        _ => return Err("unsupported sdiff option".into()),
                    }
                }
            }
        }
    }
    if args.len() != 2 || !(5..=65536).contains(&width) {
        return Err("usage: sdiff [-st] [-w WIDTH] FILE FILE".into());
    }
    let data = texts(args)?;
    let left = lines(&data[0]);
    let step = if expand { 1 } else { 8 };
    let col = ((width + step + 3) / 2 / step * step).min(width);
    let half = col.saturating_sub(3).min(width - col);
    let col = if half == 0 { width } else { col };
    let mut row = Vec::new();
    let pad = |row: &mut Vec<u8>, mut x: usize, to: usize| {
        while !expand && x / 8 < to / 8 {
            row.push(b'\t');
            x = x / 8 * 8 + 8;
        }
        row.resize(row.len() + to.saturating_sub(x), b' ');
    };
    let part = |row: &mut Vec<u8>, line: &[u8]| {
        let mut x = 0;
        for &c in line {
            if c == b'\n' {
                break;
            }
            let next = if c == b'\t' { x / 8 * 8 + 8 } else { x + 1 };
            if next > half {
                break;
            }
            if expand && c == b'\t' {
                pad(row, x, next);
            } else {
                row.push(c);
            }
            x = next;
        }
        x
    };
    let mut print = |a: &[u8], b: &[u8], changed: bool| -> Result<(), String> {
        row.clear();
        let mut x = part(&mut row, a);
        let (la, lb) = (a.ends_with(b"\n"), b.ends_with(b"\n"));
        if changed {
            let marker = if a.is_empty() {
                b'>'
            } else if b.is_empty() {
                b'<'
            } else if la == lb {
                b'|'
            } else if la {
                b'/'
            } else {
                b'\\'
            };
            let middle = (half + col - 1) / 2;
            pad(&mut row, x, middle);
            row.push(marker);
            x = middle + 1;
        }
        if !b.is_empty() && b != b"\n" {
            pad(&mut row, x, col);
            part(&mut row, b);
        }
        if la || lb {
            row.push(b'\n');
        }
        write_fd(1, &row)
    };
    let patch = DiffOptions::new()
        .set_context_len(0)
        .create_patch_bytes(&data[0], &data[1]);
    let right = lines(&data[1]);
    let mut pos = 0;
    for h in patch.hunks() {
        let (a, b) = (h.old_range(), h.new_range());
        let start = offset(a);
        if !suppress {
            for l in &left[pos..start] {
                print(l, l, false)?;
            }
        }
        for i in 0..a.len().max(b.len()) {
            print(
                if i < a.len() { left[start + i] } else { b"" },
                if i < b.len() { right[offset(b) + i] } else { b"" },
                true,
            )?;
        }
        pos = start + a.len();
    }
    if !suppress {
        for l in &left[pos..] {
            print(l, l, false)?;
        }
    }
    Ok(i32::from(!patch.hunks().is_empty()))
}

pub(super) fn diff3(mut args: &[&[u8]]) -> Result<i32, String> {
    let (mut merge, mut ancestor) = (false, true);
    let mut labels = Vec::new();
    while let Some((&arg, rest)) = args.split_first() {
        match arg {
            b"--" => {
                args = rest;
                break;
            }
            b"-m" | b"--merge" => merge = true,
            b"-E" => ancestor = false,
            b"-mE" | b"-Em" => {
                merge = true;
                ancestor = false;
            }
            b"-L" | b"--label" => {
                let (&v, tail) = rest.split_first().ok_or("missing label")?;
                labels.push(v);
                args = tail;
                continue;
            }
            _ if arg.starts_with(b"-") && arg != b"-" => return Err("unsupported diff3 option".into()),
            _ => break,
        }
        args = rest;
    }
    if args.len() != 3 || labels.len() > 3 || !merge && (!labels.is_empty() || !ancestor) {
        return Err("usage: diff3 [-m [-E] [-L LABEL]...] MINE OLD YOURS".into());
    }
    let d = texts(args)?;
    let names: [&[u8]; 3] = core::array::from_fn(|i| labels.get(i).copied().unwrap_or(args[i]));
    let mut conflicts = 0;
    // Map both edit scripts into base coordinates. Adjacent edits share a report.
    let files = [lines(&d[0]), lines(&d[1]), lines(&d[2])];
    let mut edits = Vec::new();
    for side in [0, 2] {
        let patch = DiffOptions::new()
            .set_context_len(0)
            .create_patch_bytes(&d[1], &d[side]);
        for h in patch.hunks() {
            let r = h.old_range();
            edits.push((offset(r), offset(r) + r.len(), side, h.new_range().len()));
        }
    }
    edits.sort_unstable();
    let mut cursor = [0usize; 3];
    let mut i = 0;
    while let Some(&(start, ..)) = edits.get(i) {
        if merge {
            for l in &files[1][cursor[1]..start] {
                write_fd(1, l)?;
            }
        }
        let mut end = start;
        let begin = cursor.map(|p| p + (start - cursor[1]));
        let mut sizes = [0usize; 3];
        let mut removed = [0usize; 3];
        while let Some(&(a, b, side, len)) = edits.get(i) {
            if a > end {
                break;
            }
            end = end.max(b);
            sizes[side] += len;
            removed[side] += b - a;
            i += 1;
        }
        for k in 0..3 {
            cursor[k] = begin[k] + (end - start - removed[k]) + sizes[k];
        }
        let chunk = |k: usize| &files[k][begin[k]..cursor[k]];
        let odd = if chunk(0) == chunk(1) {
            3
        } else if chunk(0) == chunk(2) {
            2
        } else if chunk(1) == chunk(2) {
            1
        } else {
            0
        };
        if merge {
            let print = |k| -> Result<(), String> {
                for l in chunk(k) {
                    write_fd(1, l)?;
                }
                Ok(())
            };
            let marker = |m: &[u8], k: usize| -> Result<(), String> {
                write_fd(1, m)?;
                write_fd(1, names[k])?;
                write_fd(1, b"\n")
            };
            match odd {
                3 => print(2)?,
                1 => print(0)?,
                2 if !ancestor => print(0)?,
                _ => {
                    conflicts = 1;
                    // GNU's default -A also reports changes present on both sides.
                    let first = usize::from(odd == 2);
                    marker(b"<<<<<<< ", first)?;
                    print(first)?;
                    if first == 0 && ancestor {
                        marker(b"||||||| ", 1)?;
                        print(1)?;
                    }
                    write_fd(1, b"=======\n")?;
                    print(2)?;
                    marker(b">>>>>>> ", 2)?;
                }
            }
            continue;
        }
        write_fd(1, [b"====\n".as_slice(), b"====1\n", b"====2\n", b"====3\n"][odd])?;
        for k in if odd == 2 { [0, 2, 1] } else { [0, 1, 2] } {
            let (a, b) = (begin[k], cursor[k]);
            let loc = if a == b {
                format!("{a}a")
            } else if a + 1 == b {
                format!("{b}c")
            } else {
                format!("{},{b}c", a + 1)
            };
            write_fd(1, format!("{}:{loc}\n", k + 1).as_bytes())?;
            if !(k == 0 && odd >= 2 || k == 1 && odd == 1) {
                for l in chunk(k) {
                    emit(b"  ", l)?;
                }
            }
        }
    }
    if merge {
        for l in &files[1][cursor[1]..] {
            write_fd(1, l)?;
        }
    }
    Ok(conflicts)
}
