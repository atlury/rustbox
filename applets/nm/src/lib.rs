#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;
use alloc::{string::String, vec::Vec};
use rustbox_core::symbols::{Options, Sort};
use rustbox_sys::write_fd;

pub fn run(args: &[&[u8]]) -> Result<(), String> {
    let mut read = Options {
        sort: Sort::Name,
        dynamic: false,
        defined_only: false,
        undefined_only: false,
        external_only: false,
    };
    let mut options = true;
    let mut inputs = Vec::new();
    for &arg in args {
        match arg {
            b"--" if options => options = false,
            b"--numeric-sort" if options => read.sort = Sort::Numeric,
            b"--no-sort" if options => read.sort = Sort::None,
            b"--defined-only" if options => read.defined_only = true,
            b"--undefined-only" if options => read.undefined_only = true,
            b"--extern-only" if options => read.external_only = true,
            b"--dynamic" if options => read.dynamic = true,
            [b'-', flags @ ..] if options && !flags.is_empty() => {
                for &flag in flags {
                    match flag {
                        b'n' => read.sort = Sort::Numeric,
                        b'p' => read.sort = Sort::None,
                        b'g' => read.external_only = true,
                        b'u' => read.undefined_only = true,
                        b'D' => read.dynamic = true,
                        _ => return Err("nm: unsupported option".into()),
                    }
                }
            }
            _ => inputs.push(arg),
        }
    }
    if inputs.is_empty() {
        inputs.push(b"a.out");
    }
    rustbox_sys::each_elf(&inputs, |path, data| {
        if inputs.len() > 1 {
            write_fd(1, b"\n")?;
            write_fd(1, path)?;
            write_fd(1, b":\n")?;
        }
        listing(path, data, read)
    })
}

fn listing(path: &[u8], data: &[u8], read: Options) -> Result<(), String> {
    let Some(rows) = rustbox_core::symbols::read(data, read)? else {
        write_fd(2, b"nm: ")?;
        write_fd(2, path)?;
        return write_fd(2, b": no symbols\n");
    };
    let mut buf = Vec::with_capacity(16384);
    for row in rows {
        buf.extend_from_slice(row.prefix(&mut [0; 19]));
        let sep: &[u8] = if row.version.is_empty() {
            b""
        } else if row.default_version {
            b"@@"
        } else {
            b"@"
        };
        for part in [row.name, sep, row.version] {
            if buf.len() + part.len() + 1 > 16384 {
                write_fd(1, &buf)?;
                buf.clear();
                write_fd(1, part)?;
            } else {
                buf.extend_from_slice(part);
            }
        }
        buf.push(b'\n');
    }
    write_fd(1, &buf)
}
