// SPDX-License-Identifier: GPL-3.0-or-later
//! Literal, non-executing subset of the man and mdoc macro packages.
use super::*;
use compcol::{Decoder, Status, gzip};
use rustbox_sys::primitives::{Terminal, read_limited};

const MAX: usize = 8 << 20;
fn inflate(mut source: &[u8]) -> Result<Vec<u8>> {
    let mut decoder = gzip::Decoder::new();
    let mut buf = [0; 8192];
    let mut output = Vec::new();
    loop {
        let (p, state) = if source.is_empty() {
            decoder.finish(&mut buf)
        } else {
            decoder.decode(source, &mut buf)
        }
        .map_err(|_| "bad gzip manual")?;
        if output.len() + p.written > MAX {
            return Err("manual exceeds 8 MiB".into());
        }
        output.extend(&buf[..p.written]);
        source = &source[p.consumed..];
        if state == Status::StreamEnd && source.is_empty() {
            return Ok(output);
        }
        if p.consumed == 0 && p.written == 0 {
            return Err("incomplete gzip manual".into());
        }
    }
}
fn literal(mut text: &[u8], out: &mut Vec<u8>, macro_arg: bool) {
    while let Some((&b, rest)) = text.split_first() {
        text = rest;
        match b {
            b'"' if macro_arg => (),
            b'\\' if !text.is_empty() => {
                let esc = text[0];
                text = &text[1..];
                match esc {
                    b'"' => break,
                    b'&' | b'c' | b'%' => (),
                    b'e' | b'\\' => out.push(b'\\'),
                    b'~' | b' ' => out.push(32),
                    b'f' | b's' => {
                        if text.starts_with(b"(") {
                            text = text.get(3..).unwrap_or_default()
                        } else if text.starts_with(b"[") {
                            text = text.splitn(2, |c| *c == b']').nth(1).unwrap_or_default()
                        } else if !text.is_empty() {
                            text = &text[1..]
                        }
                    }
                    b'(' if text.len() >= 2 => {
                        out.extend_from_slice(match &text[..2] {
                            b"em" => b"--",
                            b"en" | b"hy" => b"-",
                            b"bu" => b"*",
                            b"lq" | b"rq" => b"\"",
                            b"aq" => b"'",
                            b"co" => b"(C)",
                            other => other,
                        });
                        text = &text[2..]
                    }
                    c if !c.is_ascii_control() => out.push(c),
                    _ => (),
                }
            }
            c if !c.is_ascii_control() || c == 9 => out.push(c),
            _ => (),
        }
    }
}

fn render(input: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut name = b"".as_slice();
    let mut indent = 0usize;
    let mut newline = true;
    for line in input.split(|&b| b == 10) {
        if out.len() > MAX {
            return Err("rendered manual too long".into());
        }
        let command = line.starts_with(b".") || line.starts_with(b"'");
        let mut arg = line;
        let mut prefix = b"".as_slice();
        if command {
            let mut parts = line[1..].splitn(2, u8::is_ascii_whitespace);
            let op = parts.next().unwrap_or_default();
            arg = parts.next().unwrap_or_default().trim_ascii();
            match op {
                b"TH" | b"Dt" => {
                    let mut words = arg.split(u8::is_ascii_whitespace).filter(|s| !s.is_empty());
                    name = words.next().unwrap_or_default();
                    literal(name, &mut out, true);
                    if let Some(section) = words.next() {
                        out.push(b'(');
                        literal(section, &mut out, true);
                        out.push(b')')
                    }
                    out.push(10);
                    continue;
                }
                b"SH" | b"Sh" | b"SS" | b"Ss" | b"PP" | b"Pp" | b"P" | b"LP" | b"sp" | b"TP"
                | b"IP" => {
                    if !out.is_empty() && !out.ends_with(b"\n\n") {
                        out.push(10)
                    }
                    if arg.is_empty() {
                        continue;
                    }
                }
                b"RS" => {
                    indent = (indent + 4).min(32);
                    continue;
                }
                b"RE" => {
                    indent = indent.saturating_sub(4);
                    continue;
                }
                b"Nm" => {
                    if arg.is_empty() {
                        arg = name
                    } else {
                        name = arg
                    }
                }
                b"Nd" => prefix = b"- ",
                b"Fl" => prefix = b"-",
                b"B" | b"I" | b"BR" | b"BI" | b"IB" | b"IR" | b"RB" | b"RI" | b"SM" | b"SB"
                | b"Li" | b"Pa" | b"Ar" | b"Em" | b"Sy" | b"Xr" | b"Cm" | b"Ic" | b"Fn" | b"Va"
                | b"Vt" | b"Er" | b"It" | b"Op" => (),
                b"so" | b"mso" | b"sy" | b"pso" | b"de" | b"am" => {
                    return Err("unsupported roff include, command or definition".into());
                }
                _ => continue,
            }
        }
        if arg.is_empty() && newline {
            continue;
        }
        newline = arg.is_empty();
        out.resize(out.len() + indent, b' ');
        out.extend(prefix);
        literal(arg, &mut out, command);
        out.push(10)
    }
    while out.ends_with(b"\n\n") {
        out.pop();
    }
    Ok(out)
}

pub(super) fn run(name: &[u8], args: &[&[u8]]) -> Result {
    let sys = Sys::confine(Access::Env)?;
    let man = name == b"man";
    let mut paths = Vec::new();
    let mut locate = false;
    let mut lookup = false;
    if man {
        let p = options(
            args,
            &[(b'l', b"local-file"), (b'M', b"manpath"), (b'w', b"where")],
            false,
            b"M",
        )?;
        if p.info(b"man [-w] [-M PATH] [SECTION] PAGE | man -l FILE\n")? {
            return Ok(());
        }
        locate = p.flags.contains(&b'w');
        match p.operands.as_slice() {
            [file] if p.flags.contains(&b'l') || file.contains(&b'/') => paths.push(file.to_vec()),
            [.., page] if p.operands.len() <= 2 && !p.flags.contains(&b'l') => {
                let valid = |s: &[u8]| {
                    !s.is_empty()
                        && s.len() <= 255
                        && s.iter()
                            .all(|b| b.is_ascii_alphanumeric() || b".-_+".contains(b))
                };
                if !valid(page) {
                    return Err("invalid manual name".into());
                }
                let sections = if p.operands.len() == 2 {
                    let sec = p.operands[0];
                    if !valid(sec) {
                        return Err("bad section".into());
                    }
                    vec![sec]
                } else {
                    b"186235749".chunks(1).collect()
                };
                let env = sys.env_var(b"MANPATH");
                let search = value(&p, b'M')
                    .or(env.as_deref())
                    .unwrap_or(b"/usr/local/share/man:/usr/share/man:/usr/man");
                for section in sections {
                    for dir in search.split(|&b| b == b':').filter(|s| !s.is_empty()) {
                        if paths.len() >= 256 {
                            return Err("too many manual paths".into());
                        }
                        let path = [dir, b"/man", section, b"/", page, b".", section].concat();
                        paths.push(path.clone());
                        paths.push([&path[..], b".gz"].concat())
                    }
                }
                lookup = true
            }
            _ => return Err("expected [SECTION] PAGE".into()),
        }
    } else {
        for &arg in args {
            match arg {
                b"-man" | b"-mandoc" | b"-mdoc" | b"-Tascii" | b"-Tutf8" => (),
                b"--help" => {
                    return write_fd(
                        1,
                        b"nroff [-man|-mdoc|-mandoc] [-Tascii|-Tutf8] [FILE...]\n",
                    );
                }
                _ if arg != b"-" && arg.starts_with(b"-") => {
                    return Err("unsupported roff option".into());
                }
                _ => paths.push(arg.to_vec()),
            }
        }
        if paths.is_empty() {
            paths.push(b"-".to_vec())
        }
    }
    let (tty, inputs) = if man && !locate && sys.is_tty(1) {
        let inputs: Vec<_> = paths.iter().map(|s| stream::Operand::explicit(s)).collect();
        (Some(Terminal::pager(&inputs)?), inputs)
    } else {
        (
            None,
            stream::confine(&paths.iter().map(Vec::as_slice).collect::<Vec<_>>())?,
        )
    };
    for (path, file) in paths.iter().zip(inputs) {
        if (lookup || locate) && !matches!(file.regular_size(), Ok(Some(_))) {
            continue;
        }
        if locate {
            write_fd(1, path)?;
            return write_fd(1, b"\n");
        }
        let bytes = read_limited(filter_input(&file)?, MAX)
            .map_err(|_| "cannot read manual (8 MiB maximum)")?;
        let raw = if bytes.starts_with(&[31, 139]) {
            inflate(&bytes)?
        } else {
            bytes
        };
        let out = render(&raw)?;
        if let Some(tty) = &tty {
            return crate::pager::manual(tty, &out);
        }
        write_fd(1, &out)?;
        if man {
            return Ok(());
        }
    }
    if man {
        return Err("manual entry not found".into());
    }
    Ok(())
}
