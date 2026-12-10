//! Standalone byte-oriented stream editor.
#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;
mod exec;

use alloc::{format, string::String, vec::Vec};
use exec::{Config, Exec};
use rustbox_sedes::script::{Opts, ParseError, Parser};
use rustbox_sys::{stream, write_fd};

enum ScriptArg<'a> {
    Text(&'a [u8]),
    File(usize),
}

pub fn run(args: &[&[u8]]) -> Result<(), String> {
    let mut cfg = Config {
        quiet: false,
        separate: false,
        unbuffered: false,
        delim: b'\n',
        line_len: 70,
    };
    let mut scripts = Vec::new();
    let mut script_files = Vec::new();
    let mut inputs = Vec::new();
    let mut extended = false;
    let mut options = true;
    let mut args = args.iter().copied();
    while let Some(arg) = args.next() {
        if options && arg == b"--" {
            options = false;
            continue;
        }
        if !options || arg.len() < 2 || arg[0] != b'-' {
            inputs.push(arg);
            continue;
        }
        let (flags, value) = if let Some(long) = arg.strip_prefix(b"--") {
            let mut parts = long.splitn(2, |&b| b == b'=');
            let flag: &[u8] = match parts.next().unwrap() {
                b"help" if arg == b"--help" => return write_fd(1, b"usage: sed [-nErsuz] [-l WIDTH] [-e SCRIPT | -f FILE]... [SCRIPT] [FILE...]\n"),
                b"version" if arg == b"--version" => return write_fd(1, b"rustbox sed (sedes 0.3.0)\n"),
                b"silent" | b"quiet" => b"n", b"regexp-extended" => b"E",
                b"expression" => b"e", b"file" => b"f", b"line-length" => b"l",
                b"separate" => b"s", b"unbuffered" => b"u", b"null-data" | b"zero-terminated" => b"z",
                _ => return Err(format!("sed: unsupported option {}", String::from_utf8_lossy(arg))),
            };
            (flag, parts.next())
        } else {
            (&arg[1..], None)
        };
        for (i, &flag) in flags.iter().enumerate() {
            if matches!(flag, b'e' | b'f' | b'l') {
                let val = if let Some(v) = value {
                    v
                } else if i + 1 < flags.len() {
                    &flags[i + 1..]
                } else {
                    args.next().ok_or("sed: missing option argument")?
                };
                match flag {
                    b'e' => scripts.push(ScriptArg::Text(val)),
                    b'f' => {
                        scripts.push(ScriptArg::File(script_files.len()));
                        script_files.push(val);
                    }
                    _ => {
                        cfg.line_len = core::str::from_utf8(val)
                            .ok()
                            .and_then(|s| s.parse::<u32>().ok())
                            .ok_or("sed: invalid line width")?
                            .into()
                    }
                }
                break;
            }
            if value.is_some() {
                return Err("sed: unexpected option argument".into());
            }
            match flag {
                b'n' => cfg.quiet = true,
                b'E' | b'r' => extended = true,
                b's' => cfg.separate = true,
                b'u' => cfg.unbuffered = true,
                b'z' => cfg.delim = 0,
                _ => return Err(format!("sed: unsupported option -{}", flag as char)),
            }
        }
    }
    if scripts.is_empty() {
        if inputs.is_empty() {
            return Err("sed: missing script".into());
        }
        scripts.push(ScriptArg::Text(inputs.remove(0)));
    }
    if inputs.is_empty() {
        inputs.push(b"-");
    }
    let count = script_files.len();
    script_files.extend_from_slice(&inputs);
    let mut operands = stream::confine(&script_files)?;
    let data = operands.split_off(count);
    let mut chunks = Vec::new();
    for script in scripts {
        let chunk = match script {
            ScriptArg::Text(s) => s.to_vec(),
            ScriptArg::File(i) => {
                let file = operands[i]
                    .open()
                    .map_err(|e| format!("sed: script: {e}"))?;
                let mut buf = [0; 8192];
                let mut script = Vec::new();
                loop {
                    let n = file.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    if script.len() + n > 64 << 20 {
                        return Err("sed: script exceeds 64 MiB".into());
                    }
                    script.extend_from_slice(&buf[..n]);
                }
                script
            }
        };
        chunks.push(chunk);
    }
    let mut parser = Parser::new(Opts {
        ere: extended,
        null_data: cfg.delim == 0,
    });
    let mut script = parser
        .parse_all(&chunks)
        .and_then(|quiet| parser.finish(quiet))
        .map_err(|e| match e {
            ParseError::Bad(m) => format!("sed: {m}"),
            ParseError::Refused(m) => format!("sed: unsupported: {m}"),
        })?;
    cfg.quiet |= script.quiet;
    let files = inputs.into_iter().map(|s| s.to_vec()).zip(data).collect();
    let status = Exec::new(&mut script, cfg, files).run();
    if status != 0 {
        stream::exit(status);
    }
    Ok(())
}
