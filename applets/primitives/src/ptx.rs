// SPDX-License-Identifier: GPL-3.0-or-later
//! Byte-oriented permuted index. Keep one input buffer per file and sort offsets.
use super::{options, stream};
use alloc::{format, string::String, vec::Vec};
use rustbox_core::fxhash::FxSet;
use core::ops::Range;
use rustbox_sedes::compat::{CompiledRegex, RegexSyntax, compile_regex_icase};
use rustbox_sys::primitives::{Access, Resize, Sys};

fn space(b: u8) -> bool {
    b.is_ascii_whitespace() || b == 11
}
fn leading(s: &[u8]) -> usize {
    s.iter().take_while(|&&b| space(b)).count()
}
fn trim(s: &[u8]) -> &[u8] {
    &s[..s.iter().rposition(|&b| !space(b)).map_or(0, |i| i + 1)]
}
fn read(r: &stream::Reader) -> Result<Vec<u8>, String> {
    let mut buf = [0; 8192];
    let mut out = Vec::new();
    loop {
        let n = r.read(&mut buf)?;
        if n == 0 {
            return Ok(out);
        }
        out.try_reserve(n)
            .map_err(|_| "ptx: input exceeds available memory")?;
        out.extend(&buf[..n]);
    }
}
fn unescape(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < s.len() {
        let c = s[i];
        i += 1;
        if c != b'\\' {
            out.push(c);
            continue;
        }
        let Some(&c) = s.get(i) else { break };
        i += 1;
        let escaped = match c {
            b'a' => 7,
            b'b' => 8,
            b'f' => 12,
            b'n' => 10,
            b'r' => 13,
            b't' => 9,
            b'v' => 11,
            b'c' => break,
            b'x' | b'0' => {
                let radix = if c == b'x' { 16 } else { 8 };
                let mut v = 0u8;
                let mut digits = 0;
                for &b in s[i..].iter().take(3) {
                    let Some(d) = (b as char).to_digit(radix) else {
                        break;
                    };
                    v = v.wrapping_mul(radix as u8).wrapping_add(d as u8);
                    digits += 1;
                }
                i += digits;
                if c == b'x' && digits == 0 {
                    out.push(b'\\');
                    c
                } else {
                    v
                }
            }
            _ => {
                out.push(b'\\');
                c
            }
        };
        if escaped == 0 {
            break;
        }
        out.push(escaped);
    }
    out
}
struct Words {
    regex: Option<CompiledRegex>,
    word: [bool; 256],
}
impl Words {
    fn next(&self, s: &[u8], mut i: usize) -> Option<(usize, usize)> {
        while i < s.len() {
            if let Some(re) = &self.regex {
                let (a, b, _) = re.find_next_captures(s, i, false)?;
                if b > a {
                    return Some((a, b));
                }
                i = b.checked_add(1)?;
            } else {
                while i < s.len() && !self.word[s[i] as usize] {
                    i += 1;
                }
                if i == s.len() {
                    break;
                }
                let a = i;
                while i < s.len() && self.word[s[i] as usize] {
                    i += 1;
                }
                return Some((a, i));
            }
        }
        None
    }
    fn step(&self, s: &[u8], i: usize, end: usize) -> usize {
        if let Some(re) = &self.regex {
            return i + re.match_prefix(&s[i..end], false).unwrap_or(0).max(1);
        }
        if !self.word[s[i] as usize] {
            return i + 1;
        }
        let mut j = i + 1;
        while j < end && self.word[s[j] as usize] {
            j += 1;
        }
        j
    }
}
struct Hit {
    file: usize,
    context: Range<usize>,
    key: Range<usize>,
    reference: Range<usize>,
    line: usize,
}
#[derive(Clone, Copy, PartialEq)]
enum Format {
    Plain,
    Roff,
    Tex,
}
struct Layout<'a> {
    fmt: Format,
    width: usize,
    gap: usize,
    traditional: bool,
    auto: bool,
    input_ref: bool,
    right: bool,
    mark: &'a [u8],
    mac: &'a [u8],
    ref_width: usize,
}
fn pad(out: &mut Vec<u8>, n: usize) {
    out.resize(out.len() + n, b' ');
}
fn field(out: &mut Vec<u8>, bytes: &[u8], fmt: Format) {
    for &c in bytes {
        match (c, fmt) {
            (b'"', Format::Roff) => out.extend(b"\"\""),
            (b'\\', Format::Tex) => out.extend(b"\\backslash{}"),
            (b'{' | b'}', Format::Tex) => out.extend([b'$', b'\\', c, b'$']),
            (b'$' | b'%' | b'&' | b'#' | b'_', Format::Tex) => out.extend([b'\\', c]),
            _ => out.push(if space(c) { b' ' } else { c }),
        }
    }
}
impl Layout<'_> {
    fn row(&self, file: &[u8], name: &[u8], hit: &Hit, words: &Words, max_word: usize) -> Vec<u8> {
        let s = &file[hit.context.clone()];
        let k = hit.key.start - hit.context.start;
        let kend = hit.key.end - hit.context.start;
        let has_ref = self.auto || self.input_ref;
        let half = self.width.saturating_sub(if has_ref && !self.right {
            self.ref_width + self.gap
        } else {
            0
        }) / 2;
        let mark = self.mark;
        let maxleft =
            half.saturating_sub(self.gap + if self.traditional { 0 } else { 2 * mark.len() });
        let maxright = half.saturating_sub(2 * mark.len() + usize::from(self.traditional));
        let left = trim(&s[..k]).len();
        let start = k.saturating_sub(half.saturating_add(max_word));
        let start = if start == 0 {
            0
        } else {
            words.step(s, start, k)
        };
        let mut before = start.min(left);
        while left - before > maxleft {
            before = words.step(s, before, left);
        }
        let mut before_cut = !trim(&s[..before]).is_empty();
        let over = (before + leading(&s[before..k])).saturating_sub(left);
        before += leading(&s[before..left]);
        let mut after = kend;
        while after < s.len() {
            let j = words.step(s, after, s.len());
            if j - k > maxright {
                break;
            }
            after = j;
        }
        let mut after_cut = after < s.len();
        after = kend.max(k + trim(&s[k..after]).len());
        let t0 = after + leading(&s[after..]);
        let mut t1 = t0;
        let tail_width = (maxleft + over).saturating_sub(left - before + self.gap);
        while t1 < s.len() {
            let j = words.step(s, t1, s.len());
            if j - t0 >= tail_width {
                break;
            }
            t1 = j;
        }
        let tail_cut = t1 > t0 && t1 < s.len();
        if t1 > t0 {
            after_cut = false;
        }
        let tail = trim(&s[t0..t1]);
        let h1 = trim(&s[..before]).len();
        let mut h0 = h1;
        let head_width = maxright.saturating_sub(after - k + self.gap);
        if head_width > 0 {
            h0 = start.min(h1);
            while h1 - h0 > head_width {
                h0 = words.step(s, h0, h1);
            }
        }
        let head_cut = h0 < h1 && h0 > 0;
        if h0 < h1 {
            before_cut = false;
        }
        h0 += leading(&s[h0..h1]);
        let mut out = Vec::new();
        let emit = |v: &[u8], pre: bool, post: bool| {
            let mut f = Vec::new();
            if pre && self.fmt != Format::Tex {
                f.extend(mark);
            }
            field(&mut f, v, self.fmt);
            if post && self.fmt != Format::Tex {
                f.extend(mark);
            }
            f
        };
        let t = emit(tail, false, tail_cut);
        let b = emit(&s[before..left], before_cut, false);
        let a = emit(&s[k..after], false, after_cut);
        let h = emit(&s[h0..h1], head_cut, false);
        let mut r = if self.auto {
            emit(name, false, false)
        } else {
            emit(&file[hit.reference.clone()], false, false)
        };
        if self.auto {
            r.extend(format!(":{}", hit.line).bytes());
        }
        match self.fmt {
            Format::Plain => {
                if !self.right {
                    out.extend(&r);
                    if self.auto {
                        out.push(b':');
                    }
                    let n = (self.ref_width + self.gap).saturating_sub(out.len());
                    pad(&mut out, n);
                }
                out.extend(&t);
                pad(
                    &mut out,
                    (half + over).saturating_sub(self.gap + t.len() + b.len()),
                );
                out.extend(&b);
                pad(&mut out, self.gap);
                out.extend(&a);
                if !h.is_empty() || has_ref && self.right {
                    pad(&mut out, half.saturating_sub(a.len() + h.len()));
                    out.extend(&h);
                }
                if has_ref && self.right {
                    pad(&mut out, self.gap);
                    out.extend(r);
                }
            }
            Format::Roff => {
                out.push(b'.');
                out.extend(self.mac);
                for f in [&t, &b, &a, &h].into_iter().chain(has_ref.then_some(&r)) {
                    out.extend(b" \"");
                    out.extend(f);
                    out.push(b'"');
                }
            }
            Format::Tex => {
                out.push(b'\\');
                out.extend(self.mac);
                out.push(b' ');
                let key = emit(&s[k..kend], false, false);
                let rest = emit(&s[kend..after], false, false);
                for f in [&t, &b, &key, &rest, &h]
                    .into_iter()
                    .chain(has_ref.then_some(&r))
                {
                    out.push(b'{');
                    out.extend(f);
                    out.push(b'}');
                }
            }
        }
        out.push(b'\n');
        out
    }
}
pub fn run(args: &[&[u8]]) -> Result<(), String> {
    let opts = options(
        args,
        &[
            (b'A', b"auto-reference"),
            (b'G', b"traditional"),
            (b'F', b"flag-truncation"),
            (b'M', b"macro-name"),
            (1, b"format"),
            (b'O', b""),
            (b'T', b""),
            (b'R', b"right-side-refs"),
            (b'S', b"sentence-regexp"),
            (b'W', b"word-regexp"),
            (b'b', b"break-file"),
            (b'f', b"ignore-case"),
            (b'g', b"gap-size"),
            (b'i', b"ignore-file"),
            (b'o', b"only-file"),
            (b'r', b"references"),
            (b't', b"typeset-mode"),
            (b'w', b"width"),
        ],
        false,
        b"FM\x01SWbgiow",
    )?;
    if opts.info(b"ptx [OPTION]... [FILE]...\nProduce a permuted index of file contents.\n")? {
        return Ok(());
    }
    let val = |k| {
        opts.values
            .iter()
            .rev()
            .find(|(key, _)| *key == k)
            .map(|(_, v)| *v)
    };
    let flag = |k| opts.flags.contains(&k);
    let trad = flag(b'G');
    let folded = flag(b'f');
    let number = |k, default| -> Result<usize, String> {
        match val(k) {
            None => Ok(default),
            Some(v) => core::str::from_utf8(v)
                .ok()
                .and_then(|s| s.parse().ok())
                .filter(|n| (1..=1_048_576).contains(n))
                .ok_or_else(|| "invalid output dimension".into()),
        }
    };
    let fmt = match opts
        .flags
        .iter()
        .rev()
        .find(|&&k| matches!(k, 1 | b'O' | b'T'))
    {
        Some(1) => match val(1) {
            Some(b"roff") => Format::Roff,
            Some(b"tex") => Format::Tex,
            _ => return Err("invalid ptx format".into()),
        },
        Some(b'O') => Format::Roff,
        Some(b'T') => Format::Tex,
        _ if trad => Format::Roff,
        _ => Format::Plain,
    };
    let mark = val(b'F').map(unescape).unwrap_or_else(|| b"/".to_vec());
    let mut layout = Layout {
        fmt,
        width: number(b'w', if flag(b't') { 100 } else { 72 })?,
        gap: number(b'g', 3)?,
        traditional: trad,
        auto: flag(b'A'),
        input_ref: flag(b'r'),
        right: flag(b'R'),
        mark: &mark,
        mac: val(b'M').unwrap_or(b"xx"),
        ref_width: 0,
    };
    let compile = |p: &[u8]| {
        compile_regex_icase(p, RegexSyntax::GnuDefault, folded)
            .map_err(|_| "invalid ptx regular expression")
    };
    let sentence = match val(b'S') {
        Some(b"") => None,
        Some(p) => Some(compile(&unescape(p))?),
        None if trad || layout.input_ref => Some(compile(b"\n")?),
        None => Some(compile(b"[.?!][]\"')}]*\\($\\|\n\\|\t\\|  \\)[ \t\n]*")?),
    };
    let mut words = Words {
        regex: val(b'W')
            .filter(|s| !s.is_empty())
            .map(|v| compile(&unescape(v)))
            .transpose()?,
        word: core::array::from_fn(|i| {
            if trad {
                !b" \t\n".contains(&(i as u8))
            } else {
                (i as u8).is_ascii_alphabetic()
            }
        }),
    };
    let mut files = opts.operands.clone();
    if files.is_empty() {
        files.push(b"-");
    }
    if trad && files.len() > 2 {
        return Err("extra ptx operand".into());
    }
    let output = if trad && files.len() == 2 {
        files.pop().filter(|v| *v != b"-")
    } else {
        None
    };
    let aux: Vec<_> = [b'b', b'i', b'o']
        .into_iter()
        .filter_map(|k| val(k).map(|p| (k, p)))
        .collect();
    let names: Vec<_> = aux
        .iter()
        .map(|v| v.1)
        .chain(files.iter().copied())
        .collect();
    let sys = Sys::confine(Access::NamedInputs)?;
    let (inputs, mut targets) = if let Some(path) = output {
        let inputs = names
            .iter()
            .map(|&p| stream::Operand::explicit(p))
            .collect::<Vec<_>>();
        let target = Resize::text_output(path, &inputs)?;
        (inputs, Some(target))
    } else {
        (stream::confine(&names)?, None)
    };
    let compare = |s: &[u8]| {
        if folded {
            s.to_ascii_uppercase()
        } else {
            s.to_vec()
        }
    };
    let mut only = FxSet::new();
    let mut ignore = FxSet::new();
    for ((k, _), r) in aux.iter().zip(&inputs) {
        let bytes = read(&r.open()?)?;
        if *k == b'b' {
            words.word.fill(true);
            for b in bytes {
                words.word[b as usize] = false;
            }
            if trad {
                for b in b" \t\n" {
                    words.word[*b as usize] = false;
                }
            }
        } else {
            let set = if *k == b'i' { &mut ignore } else { &mut only };
            for w in bytes.split(|&b| b == b'\n').filter(|s| !s.is_empty()) {
                set.insert(compare(w));
            }
        }
    }
    let mut data = Vec::new();
    let mut hits = Vec::new();
    let mut max_word = 0;
    for (f, (r, name)) in inputs[aux.len()..]
        .iter()
        .zip(files.iter().copied())
        .enumerate()
    {
        let bytes = read(&r.open()?)?;
        let file = if name == b"-" { b"".as_slice() } else { name };
        let mut start = 0;
        let mut line_start = 0;
        let mut line_no = 1;
        let mut scanned = 0;
        let mut ref_line = None;
        let mut ref_len = 0;
        while start < bytes.len() {
            let end = if let Some(re) = &sentence {
                match re.find_next_captures(&bytes[start..], 0, false) {
                    Some((0, _, _)) => {
                        return Err("ptx: sentence separator at start of context".into());
                    }
                    Some((_, b, _)) => start + b,
                    None => bytes.len(),
                }
            } else {
                bytes.len()
            };
            let ctx = trim(&bytes[start..end]);
            let mut pos = 0;
            while let Some((a, b)) = words.next(ctx, pos) {
                pos = b;
                max_word = max_word.max(b - a);
                for (n, &c) in bytes[scanned..start + a].iter().enumerate() {
                    if c == b'\n' {
                        line_start = scanned + n + 1;
                        line_no += 1;
                    }
                }
                scanned = start + a;
                if layout.input_ref && ref_line != Some(line_start) {
                    ref_len = bytes[line_start..]
                        .iter()
                        .take_while(|&&c| !space(c))
                        .count();
                    ref_line = Some(line_start);
                }
                if start + a < line_start + ref_len {
                    continue;
                }
                if val(b'i').is_some() || val(b'o').is_some() {
                    let key = compare(&ctx[a..b]);
                    if ignore.contains(&key) || val(b'o').is_some() && !only.contains(&key) {
                        continue;
                    }
                }
                let reference = line_start..line_start + ref_len;
                if !layout.auto {
                    layout.ref_width = layout.ref_width.max(ref_len);
                }
                let left = if layout.input_ref && start == line_start {
                    ref_len + leading(&ctx[ref_len..])
                } else {
                    0
                };
                hits.push(Hit {
                    file: f,
                    context: start + left..start + ctx.len(),
                    key: start + a..start + b,
                    reference,
                    line: line_no,
                });
            }
            start = end;
        }
        if layout.auto {
            let lines = bytes.iter().filter(|&&c| c == b'\n').count() + 1;
            layout.ref_width = layout
                .ref_width
                .max(file.len() + 1 + format!("{lines}").len());
        }
        data.push(bytes);
    }
    hits.sort_by(|a, b| {
        let x = &data[a.file][a.key.clone()];
        let y = &data[b.file][b.key.clone()];
        if folded {
            x.iter()
                .map(u8::to_ascii_uppercase)
                .cmp(y.iter().map(u8::to_ascii_uppercase))
        } else {
            x.cmp(y)
        }
    });
    let fd = if let Some(t) = &mut targets {
        let fd = t.descriptor(0).map_err(|_| "cannot open index output")?;
        sys.ftruncate_fd(fd, 0)
            .map_err(|_| "cannot truncate index output")?;
        fd
    } else {
        1
    };
    for hit in hits {
        let name = files[hit.file];
        rustbox_sys::write_fd(
            fd,
            &layout.row(
                &data[hit.file],
                if name == b"-" { b"" } else { name },
                &hit,
                &words,
                max_word,
            ),
        )?;
    }
    if let Some(t) = targets {
        t.finish().map_err(|_| "cannot close index output")?;
    }
    Ok(())
}
