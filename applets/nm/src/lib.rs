#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;
use alloc::{string::String, vec::Vec};
use rustbox_sys::write_fd;

pub fn run(args: &[&[u8]]) -> Result<(), String> {
    let mut numeric = false;
    let mut options = true;
    let mut input = None;
    for &arg in args {
        match arg {
            b"--" if options => options = false,
            b"-n" | b"--numeric-sort" if options => numeric = true,
            [b'-', _, ..] if options => return Err("nm: unsupported option".into()),
            _ if input.is_some() => return Err("nm: expected one ELF file".into()),
            _ => input = Some(arg),
        }
    }
    let path = input.unwrap_or(b"a.out");
    let data = rustbox_sys::elf_input(path)?;
    let Some(rows) = rustbox_core::symbols::read(&data, numeric)? else {
        write_fd(2, b"nm: ")?;
        write_fd(2, path)?;
        return write_fd(2, b": no symbols\n");
    };
    let mut buf = Vec::with_capacity(16384);
    for row in rows {
        buf.extend_from_slice(&row.prefix());
        if buf.len() + row.name.len() + 1 > 16384 {
            write_fd(1, &buf)?;
            buf.clear();
            write_fd(1, row.name)?;
        } else {
            buf.extend_from_slice(row.name);
        }
        buf.push(b'\n');
    }
    write_fd(1, &buf)
}
