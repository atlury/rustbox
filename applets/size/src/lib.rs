#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;

use alloc::{
    format,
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

fn row([text, data, bss]: [u64; 3], name: &[u8], archive: Option<&[u8]>) -> Result<(), String> {
    let total = text
        .checked_add(data)
        .and_then(|n| n.checked_add(bss))
        .ok_or("size: total overflow")?;
    let mut line = format!("{text:7}\t{data:7}\t{bss:7}\t{total:7}\t{total:7x}\t").into_bytes();
    line.extend_from_slice(name);
    if let Some(archive) = archive {
        line.extend_from_slice(b" (ex ");
        line.extend_from_slice(archive);
        line.push(b')');
    }
    line.push(b'\n');
    write_fd(1, &line)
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
    let mut display = |data: &[u8], name: &[u8], archive: Option<&[u8]>| {
        let sizes = counts(data)?;
        if totals {
            for (sum, n) in sums.iter_mut().zip(sizes) {
                *sum = sum.checked_add(n).ok_or("size: totals overflow")?;
            }
        }
        if first {
            write_fd(
                1,
                b"   text\t   data\t    bss\t    dec\t    hex\tfilename\n",
            )?;
            first = false;
        }
        row(sizes, name, archive)
    };
    rustbox_sys::each_elf(&operands, |name, file| {
        if file.starts_with(b"!<arch>\n") {
            for member in rustbox_core::archive::parse(file)?.members {
                display(
                    member
                        .contents
                        .as_deref()
                        .ok_or("size: missing member data")?,
                    &member.name,
                    Some(name),
                )?;
            }
            Ok(())
        } else {
            display(file, name, None)
        }
    })?;
    if totals {
        row(sums, b"(TOTALS)", None)?;
    }
    Ok(())
}
