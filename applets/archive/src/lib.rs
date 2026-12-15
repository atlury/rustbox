// SPDX-License-Identifier: GPL-3.0-or-later
#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;
use alloc::{format, string::String, vec, vec::Vec};
use rustbox_compression::{self as codec, Format as F};
use rustbox_primitive_core::{archive::*, diag::short_program_name};
use rustbox_sys::{
    primitives::{Access, FileStat, Files, Job, Sys},
    write_fd,
};
mod archives;
mod compress;
mod kmod;

fn command<'a>(argv: &'a [&'a [u8]]) -> Result<(&'a [u8], &'a [&'a [u8]])> {
    let (first, args) = argv.split_first().ok_or("missing command")?;
    let cmd = short_program_name(first);
    if matches!(
        cmd,
        b"rustbox-archive" | b"rustbox-compress" | b"rustbox-kmod" | b"kmod"
    ) {
        if matches!(cmd, b"kmod" | b"rustbox-kmod") && matches!(args, [b"--help" | b"--version" | b"-V"]) {
            return Ok((b"kmod", args));
        }
        let (tool, tail) = args.split_first().ok_or("missing applet name")?;
        if matches!(cmd, b"rustbox-kmod" | b"kmod") && !kmod::known(tool) {
            return Err("unknown kmod command".into());
        }
        Ok((tool, tail))
    } else {
        Ok((cmd, args))
    }
}
pub fn startup(argv: &[&[u8]]) -> rustbox_sys::Startup {
    match command(argv) {
        Ok((b"insmod" | b"modprobe" | b"rmmod", args)) if kmod::active(args) => {
            rustbox_sys::Startup::Module
        }
        Ok((cmd, _)) if !kmod::known(cmd) => rustbox_sys::Startup::InheritCpu,
        _ => rustbox_sys::Startup::Ordinary,
    }
}
pub fn combined(argv: &[&[u8]]) -> Result {
    let (cmd, args) = command(argv)?;
    let result = match cmd {
        _ if cmd == b"kmod" || kmod::known(cmd) => kmod::run(cmd, args),
        b"zip" | b"unzip" | b"zipinfo" | b"tar" | b"cpio" | b"mkinitramfs" | b"lsinitramfs" | b"unmkinitramfs" => {
            archives::run(cmd, args)
        }
        _ => compress::run(cmd, args),
    }
    .map_err(|e| format!("{}: {e}", String::from_utf8_lossy(cmd)));
    if let Err(e) = &result
        && matches!(cmd, b"tar" | b"bzip2" | b"bunzip2" | b"bzcat")
        && e.ends_with(ITEM_LIMIT)
    {
        write_fd(2, format!("{e}\n").as_bytes())?;
        rustbox_sys::stream::exit(2)
    }
    result
}

const ITEM_LIMIT: &str = "item size limit exceeded";

fn limit(key: &[u8]) -> Result<u64> {
    match Sys::inherited_env(key) {
        None => Ok(u64::MAX),
        Some(v) => core::str::from_utf8(&v).ok().and_then(|s| s.parse().ok())
            .ok_or_else(|| label(key, "invalid limit")),
    }
}

fn err(n: i32) -> String {
    format!("Linux errno {n}")
}
fn label(p: &[u8], e: impl core::fmt::Display) -> String {
    format!("{}: {e}", String::from_utf8_lossy(p))
}
fn join(dir: &[u8], name: &[u8]) -> Vec<u8> {
    if name.starts_with(b"/") || dir == b"." || dir.is_empty() {
        return name.to_vec();
    }
    if name == b"." {
        return dir.to_vec();
    }
    [dir, b"/", name].concat()
}
fn ident(st: &FileStat) -> (u64, u64) {
    (st.st_dev, st.st_ino)
}
fn input(
    fs: &Files,
    path: &[u8],
    use_input: impl FnOnce(&mut Source, &FileStat) -> Result,
) -> Result {
    let fd = if path == b"-" {
        0
    } else {
        fs.open_file_read(path).map_err(err)?
    };
    let mut buf = [0u8; 32768];
    let mut pos = 0usize;
    let mut cap = 0usize;
    let r = fs.fstat_fd(fd).map_err(err).and_then(|st| {
        use_input(
            &mut |b| {
                if pos < cap {
                    let n = (cap - pos).min(b.len());
                    b[..n].copy_from_slice(&buf[pos..pos + n]);
                    pos += n;
                    return Ok(n);
                }
                if b.len() >= buf.len() {
                    return loop {
                        match fs.read_fd(fd, b) {
                            Err(libc::EINTR) => continue,
                            x => break x.map_err(err),
                        }
                    };
                }
                cap = loop {
                    match fs.read_fd(fd, &mut buf) {
                        Err(libc::EINTR) => continue,
                        x => break x.map_err(err)?,
                    }
                };
                let n = cap.min(b.len());
                b[..n].copy_from_slice(&buf[..n]);
                pos = n;
                Ok(n)
            },
            &st,
        )
    });
    if fd != 0 {
        fs.close_fd(fd).map_err(err)?
    }
    r
}
fn metadata(fs: &Files, path: &[u8], mode: u32, mtime: Option<i64>) -> Result {
    if let Some(t) = mtime {
        fs.utimensat_path(None, Some(path), Some([(t, 0); 2]), true)
            .map_err(err)?
    }
    fs.chmod_path(path, mode & 0o7777).map_err(err)
}

// Write to a fresh sibling first. A failed codec, input, metadata or close
// operation leaves the prior destination untouched.
fn publish(
    fs: &Files,
    dst: &[u8],
    replace: bool,
    mode: u32,
    time: Option<i64>,
    body: impl FnOnce(i32, &[u8]) -> Result,
) -> Result {
    stage(
        fs,
        dst,
        replace,
        |tmp| fs.open_create_mode(tmp, 0o600, false, true),
        |fd, tmp| {
            let result = body(fd, tmp);
            result.and(fs.close_fd(fd).map_err(err))?;
            metadata(fs, tmp, mode, time)
        },
    )
}

// Links and regular files use the same atomic publication and cleanup.
fn stage<T>(
    fs: &Files,
    dst: &[u8],
    replace: bool,
    create: impl Fn(&[u8]) -> core::result::Result<T, i32>,
    finish: impl FnOnce(T, &[u8]) -> Result,
) -> Result {
    if dst.is_empty() || dst.ends_with(b"/") || dst.ends_with(b"/.") {
        return Err("expected a file name".into());
    }
    match fs.stat(dst, false) {
        Ok(st)
            if !replace || !matches!(st.st_mode & libc::S_IFMT, libc::S_IFREG | libc::S_IFLNK) =>
        {
            return Err(label(dst, "already exists"));
        }
        Err(e) if e != libc::ENOENT => return Err(label(dst, err(e))),
        _ => (),
    }
    for attempt in 1..=256 {
        let tmp = [dst, format!(".~{attempt}~").as_bytes()].concat();
        let value = match create(&tmp) {
            Ok(value) => value,
            Err(libc::EEXIST) => continue,
            Err(e) => return Err(label(dst, err(e))),
        };
        let result =
            finish(value, &tmp).and_then(|_| fs.rename_noreplace(&tmp, dst, !replace).map_err(err));
        if result.is_err() {
            let _ = fs.unlink(&tmp);
        }
        return result.map_err(|e| label(dst, e));
    }
    Err(label(dst, "no unused staging name"))
}
fn output(
    fs: &Files,
    dst: &[u8],
    replace: bool,
    mode: u32,
    time: Option<i64>,
    body: impl FnOnce(i32, &[u8]) -> Result,
) -> Result {
    if dst == b"-" {
        body(1, b"")
    } else {
        publish(fs, dst, replace, mode, time, body)
    }
}
fn version(cmd: &[u8]) -> Result {
    write_fd(
        1,
        format!(
            "{} (Rustbox {})\n",
            String::from_utf8_lossy(cmd),
            env!("CARGO_PKG_VERSION")
        )
        .as_bytes(),
    )
}
