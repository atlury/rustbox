// SPDX-License-Identifier: GPL-3.0-or-later
//! One pinned file, no shell escapes. Share ed's conflict-aware atomic saves.
use super::*;
use rustbox_sys::{primitives::Terminal, rewrite::Editor};
fn start(text: &[u8], at: usize) -> usize {
    text[..at]
        .iter()
        .rposition(|&b| b == 10)
        .map_or(0, |i| i + 1)
}
fn end(text: &[u8], at: usize) -> usize {
    text[at..]
        .iter()
        .position(|&b| b == 10)
        .map_or(text.len(), |i| i + at)
}
fn next(text: &[u8], at: usize) -> usize {
    if at >= text.len() {
        text.len()
    } else {
        at + scan_mcel(&text[at..], LocaleKind::Utf8).len
    }
}
fn prev(text: &[u8], at: usize) -> usize {
    let mut i = at.saturating_sub(1);
    while i > 0 && i + 3 >= at && text[i] & 192 == 128 {
        i -= 1
    }
    if next(text, i) == at {
        i
    } else {
        at.saturating_sub(1)
    }
}

fn draw(
    tty: &Terminal,
    text: &[u8],
    at: usize,
    insert: bool,
    cmd: &[u8],
    message: &[u8],
) -> Result {
    let (h, w) = tty.size().unwrap_or((24, 80));
    let rows = if h < 3 {
        23
    } else {
        usize::from(h).min(500) - 1
    };
    let cols = if w < 4 {
        79
    } else {
        usize::from(w).min(1024) - 1
    };
    let mut top = start(text, at);
    let mut row = 1;
    while top > 0 && row <= rows / 2 {
        top = start(text, top - 1);
        row += 1
    }
    let mut out = b"\x1b[H\x1b[2J".to_vec();
    let mut col = 1;
    for (y, part) in text[top..].split(|&b| b == 10).take(rows).enumerate() {
        let mut i = 0;
        let mut cells = 0;
        while i < part.len() && cells < cols {
            let g = scan_mcel(&part[i..], LocaleKind::Utf8);
            if g.ch.is_none_or(char::is_control) {
                out.push(b'?');
                cells += 1
            } else {
                if cells + g.width > cols {
                    break;
                }
                out.extend(&part[i..i + g.len]);
                cells += g.width;
            }
            i += g.len;
            if y + 1 == row && top + i <= at {
                col = cells + 1
            }
        }
        top += part.len() + 1;
        out.extend(b"\r\n")
    }
    out.extend(format!("\x1b[{};1H", rows + 1).as_bytes());
    if !cmd.is_empty() {
        out.extend(cmd)
    } else {
        out.extend_from_slice(if insert { b"-- INSERT --" } else { message });
        out.extend(format!("\x1b[{row};{col}H").as_bytes())
    }
    write_fd(1, &out)
}

pub(super) fn run(args: &[&[u8]]) -> Result {
    let p = options(args, &[(b'R', b"readonly")], false, b"")?;
    if p.info(b"vi [-R] FILE\nh j k l 0 $ gg G i a A o O x dd u :w :q :wq :q! ZZ\n")? {
        return Ok(());
    }
    let [file] = p.operands.as_slice() else {
        return Err("expected one file".into());
    };
    let sys = Sys::confine(Access::Env)?;
    let tty = if sys.is_tty(0) {
        Some(Terminal::editor()?)
    } else {
        None
    };
    let (mut editor, mut text) = Editor::open(file)?;
    let mut undo = None;
    let (mut at, mut dirty, mut insert) = (0, false, false);
    let mut cmd = Vec::new();
    let mut pending = 0;
    let mut message: &[u8] = b"";
    let input = stream::Reader::stdin();
    loop {
        if let Some(t) = &tty {
            draw(t, &text, at, insert, &cmd, message)?
        }
        message = b"";
        let mut key = if let Some(t) = &tty {
            let k = t.key()?;
            if Terminal::stopped() {
                return Err("editor interrupted".into());
            }
            k
        } else {
            let mut b = [0];
            if input.read(&mut b)? == 0 {
                return Err("missing quit command".into());
            }
            b[0]
        };
        if insert {
            match key {
                27 => {
                    insert = false;
                    if at > start(&text, at) {
                        at = prev(&text, at)
                    }
                }
                8 | 127 if at > 0 => {
                    let i = prev(&text, at);
                    text.drain(i..at);
                    at = i;
                    dirty = true
                }
                8 | 127 => (),
                c => {
                    if text.len() >= 16 << 20 {
                        return Err("editor size limit".into());
                    }
                    text.insert(at, if c == 13 { 10 } else { c });
                    at += 1;
                    dirty = true
                }
            }
            continue;
        }
        if pending == b'Z' && key == b'Z' {
            pending = 0;
            cmd.extend(b":x");
            key = 10
        }
        if !cmd.is_empty() {
            match key {
                27 => cmd.clear(),
                8 | 127 => {
                    cmd.pop();
                }
                10 | 13 => {
                    let write = matches!(cmd.as_slice(), b":w" | b":wq") || cmd == b":x" && dirty;
                    let quit = matches!(cmd.as_slice(), b":q" | b":q!" | b":wq" | b":x");
                    let force = cmd == b":q!";
                    cmd.clear();
                    if write {
                        let result = if p.flags.contains(&b'R') {
                            Err("read-only".into())
                        } else {
                            editor.save(&text)
                        };
                        if let Err(e) = result {
                            if tty.is_none() {
                                return Err(e);
                            }
                            message = b"Write failed";
                            continue;
                        }
                        dirty = false;
                        message = b"Written"
                    }
                    if quit {
                        if !dirty || force {
                            if tty.is_some() {
                                write_fd(1, b"\x1b[H\x1b[2J")?
                            }
                            return Ok(());
                        }
                        message = b"Unsaved changes"
                    }
                    if !write && !quit {
                        if tty.is_none() {
                            return Err("unknown editor command".into());
                        }
                        message = b"Unknown command"
                    }
                }
                c @ 32..=126 if cmd.len() < 64 => cmd.push(c),
                _ => (),
            }
            continue;
        }
        let pair = core::mem::take(&mut pending);
        let begin = start(&text, at);
        let stop = end(&text, at);
        match (pair, key) {
            (_, 27) | (0, 10 | 13) => (),
            (0, b':') => cmd.push(b':'),
            (0, b'd' | b'Z' | b'g') => pending = key,
            (b'g', b'g') => at = 0,
            (0, b'G') => at = start(&text, text.len().saturating_sub(1)),
            (0, b'h') => at = prev(&text, at).max(begin),
            (0, b'l') => at = next(&text, at).min(stop),
            (0, b'0') => at = begin,
            (0, b'$') => at = prev(&text, stop).max(begin),
            (0, b'j' | b'k') => {
                let line = if key == b'j' {
                    if stop == text.len() {
                        continue;
                    }
                    stop + 1
                } else {
                    if begin == 0 {
                        continue;
                    }
                    start(&text, begin - 1)
                };
                let mut old = begin;
                let mut new = line;
                while old < at && new < text.len() && text[new] != 10 {
                    old = next(&text, old);
                    new = next(&text, new)
                }
                at = new
            }
            (0, b'u') => {
                if let Some((old, pos)) = undo.take() {
                    undo = Some((core::mem::replace(&mut text, old), at));
                    at = pos;
                    dirty = true
                }
            }
            (0, b'i' | b'a' | b'A' | b'o' | b'O' | b'x') | (b'd', b'd') => {
                undo = Some((text.clone(), at));
                if key == b'd' {
                    text.drain(begin..(stop + 1).min(text.len()));
                    at = begin;
                    dirty = true
                } else if key == b'x' {
                    if at < stop {
                        let new = next(&text, at);
                        text.drain(at..new);
                        dirty = true
                    }
                } else {
                    insert = true;
                    at = match key {
                        b'a' => next(&text, at).min(stop),
                        b'A' => stop,
                        b'o' | b'O' => {
                            if text.len() >= 16 << 20 {
                                return Err("editor size limit".into());
                            }
                            let i = if key == b'o' { stop } else { begin };
                            text.insert(i, 10);
                            dirty = true;
                            i + usize::from(key == b'o')
                        }
                        _ => at,
                    }
                }
            }
            _ if tty.is_none() => return Err("unsupported editor input".into()),
            _ => message = b"Unknown key",
        }
    }
}
