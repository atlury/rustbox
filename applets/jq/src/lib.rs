#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;

mod filter;
mod value;

use alloc::{
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use rustbox_sys::{stream, write_fd};
use value::{JsonLexer, V, parse_single};

type Result<T = ()> = core::result::Result<T, String>;

fn text(b: &[u8]) -> Result<&str> {
    core::str::from_utf8(b).map_err(|_| "invalid UTF-8".into())
}

fn fail(code: i32, msg: &str) -> ! {
    let _ = write_fd(2, format!("jq: {msg}\n").as_bytes());
    stream::exit(code)
}

pub fn run(args: &[&[u8]]) -> Result {
    let (mut compact, mut raw, mut slurp, mut null, mut status, mut sorted, mut join) =
        (false, false, false, false, false, false, false);
    let mut lines = false;
    let mut globals: Vec<(String, V)> = Vec::new();
    let mut args = args.iter().copied();
    let program = loop {
        let Some(a) = args.next() else { break "." };
        match a {
            b"--" => break text(args.next().ok_or("expected filter")?)?,
            b"--arg" | b"--argjson" => {
                let k = text(args.next().ok_or("missing name")?)?;
                let val = args.next().ok_or("missing value")?;
                let v = if a == b"--arg" {
                    text(val)?.to_string().into()
                } else {
                    parse_single(val)?
                };
                globals.push((String::from(k), v));
            }
            b"--compact-output" => compact = true,
            b"--raw-output" => raw = true,
            b"--raw-input" => lines = true,
            b"--null-input" => null = true,
            b"--sort-keys" => sorted = true,
            b"--slurp" => slurp = true,
            b"--exit-status" => status = true,
            [b'-', flags @ ..] if flags.first().is_some_and(u8::is_ascii_alphabetic) => {
                for c in flags {
                    match c {
                        b'c' => compact = true,
                        b'r' => raw = true,
                        b'R' => lines = true,
                        b's' => slurp = true,
                        b'n' => null = true,
                        b'e' => status = true,
                        b'S' => sorted = true,
                        b'j' => {
                            raw = true;
                            join = true;
                        }
                        _ => return Err("unsupported jq flag".into()),
                    }
                }
            }
            _ => break text(a)?,
        }
    };
    if program.len() > 16384 {
        return Err("filter exceeds 16 KiB".into());
    }
    let mut files: Vec<_> = args.collect();
    if files.is_empty() {
        files.push(b"-");
    }
    let inputs = stream::confine(if null { &[] } else { &files })?;
    let compiled =
        filter::compile(program, &globals).unwrap_or_else(|e| fail(3, &e));

    let mut last = 4;
    let mut out = String::with_capacity(8192);
    let mut eval = |input: V| -> Result {
        let items = match compiled.run(input) {
            Ok(vs) => vs,
            Err(e) => {
                if !out.is_empty() {
                    let _ = write_fd(1, out.as_bytes());
                    out.clear();
                }
                fail(5, &e);
            }
        };
        for v in items {
            last = if v.as_bool() { 0 } else { 1 };
            if raw && let V::Str(s) = &v {
                out.push_str(s);
            } else {
                v.render(&mut out, !compact, sorted, 0)
                    .map_err(|_| "invalid output")?;
            }
            if !join {
                out.push('\n');
            }
            if out.len() >= 65536 {
                write_fd(1, out.as_bytes())?;
                out.clear();
            }
        }
        if !out.is_empty() {
            write_fd(1, out.as_bytes())?;
            out.clear();
        }
        Ok(())
    };
    if null {
        eval(V::Null)?;
    } else {
        let mut all = vec![];
        let mut total = 0;
        let mut buf = Vec::new();
        let string = |bytes: &[u8]| V::Str(String::from_utf8_lossy(bytes).as_ref().into());
        for file in inputs {
            let reader = file.open()?;
            let mut chunk = [0; 16384];
            loop {
                let n = reader.read(&mut chunk)?;
                if n == 0 {
                    break;
                }
                total += n;
                if total > 16 << 20 {
                    return Err("input exceeds 16 MiB".into());
                }
                if lines && !slurp {
                    for part in chunk[..n].split_inclusive(|&b| b == b'\n') {
                        if let Some(line) = part.strip_suffix(b"\n") {
                            buf.extend_from_slice(line);
                            eval(string(&buf))?;
                            buf.clear();
                        } else {
                            buf.extend_from_slice(part);
                        }
                    }
                } else {
                    buf.extend_from_slice(&chunk[..n]);
                }
            }
            if !lines {
                let mut lexer = JsonLexer::new(&buf);
                while let Some(value) = lexer.next_value().unwrap_or_else(|e| fail(5, &e)) {
                    if slurp {
                        all.push(value);
                    } else {
                        eval(value)?;
                    }
                }
                buf.clear();
            }
        }
        if lines {
            if slurp || !buf.is_empty() {
                eval(string(&buf))?;
            }
        } else if slurp {
            eval(all.into_iter().collect())?;
        }
    }
    if status && last != 0 {
        stream::exit(last);
    }
    Ok(())
}
