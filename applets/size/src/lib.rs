#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;

use alloc::{
    string::{String, ToString},
    vec::Vec,
};
use elf::abi::{SHF_ALLOC, SHF_EXECINSTR, SHF_WRITE, SHT_NOBITS};
use rustbox_sys::write_fd;

// Berkeley size counts read-only allocated sections as text, including read-only NOBITS.
fn counts(data: &[u8]) -> Result<[u64; 3], String> {
    let elf = rustbox_core::read_elf(data)?;
    let sections = elf
        .section_headers()
        .ok_or("size: missing ELF section headers")?;
    let mut sizes = [0u64; 3];
    for idx in 0..sections.len() {
        let section = sections.get(idx).map_err(|e| e.to_string())?;
        if section.sh_flags & u64::from(SHF_ALLOC) == 0 {
            continue;
        }
        elf.section_data(&section).map_err(|e| e.to_string())?;
        let bucket = if section.sh_flags & u64::from(SHF_EXECINSTR) != 0
            || section.sh_flags & u64::from(SHF_WRITE) == 0
        {
            0
        } else if section.sh_type == SHT_NOBITS {
            2
        } else {
            1
        };
        sizes[bucket] = sizes[bucket]
            .checked_add(section.sh_size)
            .ok_or("size: section total overflow")?;
    }
    Ok(sizes)
}

struct OutBuf(Vec<u8>);

impl OutBuf {
    fn write(&mut self, bytes: &[u8]) -> Result<(), String> {
        if self.0.len() + bytes.len() > 16384 {
            self.flush()?;
        }
        if bytes.len() >= 16384 {
            return write_fd(1, bytes);
        }
        self.0.extend_from_slice(bytes);
        Ok(())
    }
    fn flush(&mut self) -> Result<(), String> {
        if !self.0.is_empty() {
            write_fd(1, &self.0)?;
            self.0.clear();
        }
        Ok(())
    }
}

impl core::fmt::Write for OutBuf {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        self.0.extend_from_slice(s.as_bytes());
        Ok(())
    }
}

fn row(
    out: &mut OutBuf,
    [text, data, bss]: [u64; 3],
    name: &[u8],
    archive: Option<&[u8]>,
) -> Result<(), String> {
    use core::fmt::Write;
    let total = text
        .checked_add(data)
        .and_then(|n| n.checked_add(bss))
        .ok_or("size: total overflow")?;
    if out.0.len() + 128 > 16384 {
        out.flush()?;
    }
    let _ = write!(out, "{text:7}\t{data:7}\t{bss:7}\t{total:7}\t{total:7x}\t");
    out.write(name)?;
    if let Some(archive) = archive {
        out.write(b" (ex ")?;
        out.write(archive)?;
        out.write(b")")?;
    }
    out.write(b"\n")
}

pub fn run(args: &[&[u8]]) -> Result<(), String> {
    let mut operands = Vec::new();
    let mut options = true;
    let mut totals = false;
    for &arg in args {
        match arg {
            b"--" if options => options = false,
            b"--format=berkeley" if options => (),
            b"--totals" if options => totals = true,
            [b'-', flags @ ..] if options && !flags.is_empty() => {
                for flag in flags {
                    match flag {
                        b'B' | b'd' => (),
                        b't' => totals = true,
                        _ => return Err("size: unsupported option".into()),
                    }
                }
            }
            _ => operands.push(arg),
        }
    }
    if operands.is_empty() {
        operands.push(b"a.out");
    }
    let mut first = true;
    let mut sums = [0u64; 3];
    let mut out = OutBuf(Vec::with_capacity(4096));
    let mut display = |data: &[u8], name: &[u8], archive: Option<&[u8]>| {
        let sizes = counts(data)?;
        if totals {
            for (sum, n) in sums.iter_mut().zip(sizes) {
                *sum = sum.checked_add(n).ok_or("size: totals overflow")?;
            }
        }
        if first {
            out.write(b"   text\t   data\t    bss\t    dec\t    hex\tfilename\n")?;
            first = false;
        }
        row(&mut out, sizes, name, archive)
    };
    rustbox_sys::each_elf(&operands, |name, file| {
        if file.starts_with(b"!<arch>\n") {
            rustbox_core::archive::walk(file, &mut |_, member_name, _, contents| {
                display(
                    contents.ok_or("size: missing member data")?,
                    member_name,
                    Some(name),
                )
            })?;
            Ok(())
        } else {
            display(file, name, None)
        }
    })?;
    if totals {
        row(&mut out, sums, b"(TOTALS)", None)?;
    }
    out.flush()
}
