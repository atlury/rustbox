//! Standalone byte-oriented stream editor.
#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;
mod exec;
mod ed;
pub use ed::edit;

use alloc::{format, string::String, vec::Vec};
use exec::{Config, Exec};
use rustbox_sedes::script::{Opts, ParseError, Parser};
use rustbox_sys::{rewrite, stream, write_fd};

enum ScriptArg<'a> {
    Text(&'a [u8]),
    File(usize),
}

pub fn run(args: &[&[u8]]) -> Result<(), String> {
    let mut cfg = Config {
        quiet: false,
        posix_eof: rustbox_sys::primitives::Sys::inherited_env(b"POSIXLY_CORRECT").is_some(),
        separate: false,
        unbuffered: false,
        delim: b'\n',
        line_len: 70,
    };
    let mut scripts = Vec::new();
    let mut script_files = Vec::new();
    let mut inputs = Vec::new();
    let mut suffix = None;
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
                b"help" if arg == b"--help" => return write_fd(1, b"usage: sed [-nErsuz] [-i[SUFFIX]] [-l WIDTH] [-e SCRIPT | -f FILE]... [SCRIPT] [FILE...]\n"),
                b"version" if arg == b"--version" => return write_fd(1, b"rustbox sed (sedes 0.3.0)\n"),
                b"silent" | b"quiet" => b"n", b"regexp-extended" => b"E",
                b"in-place" => b"i", b"expression" => b"e", b"file" => b"f", b"line-length" => b"l",
                b"separate" => b"s", b"unbuffered" => b"u", b"null-data" | b"zero-terminated" => b"z",
                _ => return Err(format!("sed: unsupported option {}", String::from_utf8_lossy(arg))),
            };
            (flag, parts.next())
        } else {
            (&arg[1..], None)
        };
        for (i, &flag) in flags.iter().enumerate() {
            if flag == b'i' {
                suffix = Some(value.unwrap_or(&flags[i + 1..]));
                cfg.separate = true;
                break;
            }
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
    // Only explicit -e arguments may declare extra input operands. Positional
    // programs and -f scripts keep the original input-only contract.
    let explicit = !scripts.is_empty() && script_files.is_empty() && suffix.is_none();
    if scripts.is_empty() {
        if inputs.is_empty() {
            return Err("sed: missing script".into());
        }
        scripts.push(ScriptArg::Text(inputs.remove(0)));
    }
    if inputs.is_empty() && suffix.is_none() {
        inputs.push(b"-");
    }
    if suffix.is_some_and(|s| s.contains(&b'/')) {
        return Err("sed: backup must be in the input directory".into());
    }
    let count = script_files.len();
    let (operands, data) = if suffix.is_none() && !explicit {
        script_files.extend_from_slice(&inputs);
        let mut all = stream::confine(&script_files)?;
        let data = all.split_off(count);
        (all, data)
    } else {
        (Vec::new(), Vec::new())
    };
    let mut chunks = Vec::new();
    for script in scripts {
        let chunk = match script {
            ScriptArg::Text(s) => s.to_vec(),
            ScriptArg::File(i) if suffix.is_some() => stream::edit_script(script_files[i])?,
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
    let compile = || -> Result<_, String> {
        let mut parser = Parser::new(Opts {
            ere: extended,
            null_data: cfg.delim == 0,
        });
        let script = parser
            .parse_all(&chunks)
            .and_then(|quiet| parser.finish(quiet))
            .map_err(|e| match e {
                ParseError::MissingLabel(m) => {
                    let _ = write_fd(2, format!("sed: {m}\n").as_bytes());
                    stream::exit(4)
                }
                ParseError::Bad(m) => format!("sed: {m}"),
                ParseError::Refused(m) => format!("sed: unsupported: {m}"),
            })?;
        if !script.reads.is_empty() && !explicit {
            return Err("sed: r requires explicit -e scripts without -i".into());
        }
        Ok(script)
    };
    let interpret = |mut script: rustbox_sedes::script::Script, files, reads, fd| {
        let mut cfg = cfg;
        cfg.quiet |= script.quiet;
        Exec::new(&mut script, cfg, files, reads, fd).run()
    };
    if let Some(suffix) = suffix {
        let mut status = 0;
        let mut validated = false;
        let validate = || -> Result<(), String> {
            let code = rewrite::check_edit_script(|| compile().map(drop))?;
            if code != 0 {
                stream::exit(code);
            }
            Ok(())
        };
        if inputs.is_empty() {
            validate()?;
            write_fd(2, b"sed: no input files\n")?;
            stream::exit(4);
        }
        let targets = rewrite::EditTargets::pin(&inputs)?;
        for (i, name) in inputs.into_iter().enumerate() {
            let leaf = name.rsplit(|&b| b == b'/').next().unwrap();
            let backup = backup_name(suffix, name, leaf)?;
            match targets.edit(i, backup.as_deref(), |src, fd| {
                let (quit, bad) = interpret(compile()?, alloc::vec![(name.to_vec(), src)], Vec::new(), fd);
                if bad {
                    return Err("sed: edit input failed".into());
                }
                Ok(quit)
            }) {
                Ok(rewrite::Edited::Continue) => validated = true,
                Ok(rewrite::Edited::Quit(code)) => {
                    if status == 0 {
                        status = i32::from(code);
                    }
                    break;
                }
                Ok(rewrite::Edited::Failed(code)) => stream::exit(code),
                Err(e) => {
                    if !validated {
                        validate()?;
                    }
                    write_fd(
                        2,
                        format!("sed: {}: {e}\n", String::from_utf8_lossy(name)).as_bytes(),
                    )?;
                    stream::exit(4)
                }
                Ok(rewrite::Edited::Unreadable(e)) => {
                    if !validated {
                        validate()?;
                        validated = true;
                    }
                    write_fd(
                        2,
                        format!("sed: {}: {e}\n", String::from_utf8_lossy(name)).as_bytes(),
                    )?;
                    status = 2;
                }
            }
        }
        if status != 0 {
            stream::exit(status);
        }
        return Ok(());
    }
    let script = compile()?;
    // Only literal command-line operands may add pins. File scripts and
    // in-place workers always compile under their existing confinement.
    let (data, reads) = if explicit {
        let mut names = inputs.clone();
        names.extend(script.reads.iter().map(Vec::as_slice));
        let mut data = stream::confine(&names)?;
        let reads = data.split_off(inputs.len());
        (data, reads)
    } else {
        (data, Vec::new())
    };
    let files = inputs.into_iter().map(|s| s.to_vec()).zip(data).collect();
    let (quit, bad) = interpret(script, files, reads, 1);
    let status = if bad { 2 } else { quit.unwrap_or(0) };
    if status != 0 {
        stream::exit(status);
    }
    Ok(())
}

/// GNU suffix expansion substitutes the original operand for each star.
/// Only expansions in the original parent are authorized.
fn backup_name(suffix: &[u8], name: &[u8], leaf: &[u8]) -> Result<Option<Vec<u8>>, String> {
    if suffix.is_empty() || suffix == b"*" {
        return Ok(None);
    }
    if !suffix.contains(&b'*') {
        return Ok(Some([leaf, suffix].concat()));
    }
    let mut expanded = Vec::new();
    for &byte in suffix {
        if byte == b'*' {
            expanded.extend_from_slice(name);
        } else {
            expanded.push(byte);
        }
        if expanded.len() > 4096 {
            return Err("sed: backup name too long".into());
        }
    }
    let parent = &name[..name.len() - leaf.len()];
    let base = expanded
        .strip_prefix(parent)
        .filter(|s| !s.contains(&b'/'))
        .ok_or("sed: backup must be in the input directory")?;
    Ok(Some(base.to_vec()))
}
