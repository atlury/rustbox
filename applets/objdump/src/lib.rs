#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;

use alloc::{
    collections::BTreeMap,
    string::{String, ToString},
    vec::Vec,
};
use binbun_disasm::{Arch, Decoder, x86::Mode};
use core::fmt::Write;
use elf::{abi::*, endian::EndianParse};
use rustbox_sys::write_fd;

fn render(arch: Arch, bytes: &[u8], base: u64, code: bool, out: &mut String) -> Result<(), String> {
    let mut decoder = Decoder::new(arch, bytes, base);
    let mut offset = 0;
    while offset < bytes.len() {
        let address = base + offset as u64;
        let insn = if code {
            decoder.next().and_then(|(_, item)| item.ok())
        } else {
            None
        };
        let end = if code {
            decoder.offset().min(bytes.len())
        } else {
            (offset + 4).min(bytes.len())
        };
        write!(out, "{address:8x}:\t").map_err(|_| "objdump: formatting address")?;
        let raw = &bytes[offset..end];
        for b in raw {
            write!(out, "{b:02x} ").map_err(|_| "objdump: formatting bytes")?;
        }
        if let Some(insn) = insn {
            writeln!(out, "\t{insn}").map_err(|_| "objdump: formatting instruction")?;
        } else {
            out.push_str("\t.byte ");
            for (i, b) in raw.iter().enumerate() {
                if i != 0 {
                    out.push_str(", ");
                }
                write!(out, "0x{b:02x}").map_err(|_| "objdump: formatting data")?;
            }
            out.push('\n');
        }
        if out.len() >= 16384 {
            write_fd(1, out.as_bytes())?;
            out.clear();
        }
        offset = end;
    }
    Ok(())
}

fn disassemble(path: &[u8], bytes: &[u8], selected: &[&[u8]]) -> Result<(), String> {
    let file = rustbox_core::read_elf(bytes)?;
    if !file.ehdr.endianness.is_little() {
        return Err("objdump: unsupported byte order".into());
    }
    let arch = match file.ehdr.e_machine {
        EM_AARCH64 => Arch::AArch64,
        EM_386 => Arch::X86(Mode::Bits32),
        EM_X86_64 => Arch::X86(Mode::Bits64),
        _ => return Err("objdump: unsupported instruction set".into()),
    };
    let err = |e: elf::ParseError| e.to_string();
    let (headers, names) = file.section_headers_with_strtab().map_err(err)?;
    let headers = headers.ok_or("objdump: missing sections")?;
    let names = names.ok_or("objdump: missing section names")?;
    let mut mappings = BTreeMap::new();
    if matches!(arch, Arch::AArch64)
        && let Some((table, names)) = file.symbol_table().map_err(err)?
    {
        for symbol in table {
            if symbol.st_bind() != STB_LOCAL || symbol.st_symtype() != STT_NOTYPE {
                continue;
            }
            let name = names.get_raw(symbol.st_name as usize).map_err(err)?;
            let code = match name.split(|&b| b == b'.').next() {
                Some(b"$d") => false,
                Some(b"$x") => true,
                _ => continue,
            };
            if symbol.st_shndx == SHN_XINDEX {
                return Err("objdump: extended mapping-symbol index unsupported".into());
            }
            mappings.insert((usize::from(symbol.st_shndx), symbol.st_value), code);
        }
    }
    let mut found = alloc::vec![false; selected.len()];
    let mut out = String::with_capacity(16_640);
    write_fd(1, path)?;
    write_fd(1, b":\n")?;
    for i in 0..headers.len() {
        let h = headers.get(i).map_err(err)?;
        let name = names.get_raw(h.sh_name as usize).map_err(err)?;
        let mut wanted = selected.is_empty();
        for (j, item) in selected.iter().enumerate() {
            if *item == name {
                found[j] = true;
                wanted = true;
            }
        }
        if !wanted
            || h.sh_size == 0
            || h.sh_type == SHT_NOBITS
            || h.sh_flags & u64::from(SHF_EXECINSTR) == 0
        {
            continue;
        }
        let (data, compressed) = file.section_data(&h).map_err(err)?;
        if compressed.is_some() {
            return Err("objdump: compressed code section".into());
        }
        let end = h
            .sh_addr
            .checked_add(h.sh_size)
            .ok_or("objdump: section address overflow")?;
        write_fd(1, b"\nDisassembly of section ")?;
        write_fd(1, name)?;
        write_fd(1, b":\n")?;
        let mut offset = 0;
        let mut code = true;
        for (&(_, address), &next_code) in mappings.range((i, 0)..=(i, u64::MAX)) {
            if address < h.sh_addr || address > end {
                return Err("objdump: mapping symbol outside section".into());
            }
            let next = (address - h.sh_addr) as usize;
            render(
                arch,
                &data[offset..next],
                h.sh_addr + offset as u64,
                code,
                &mut out,
            )?;
            offset = next;
            code = next_code;
        }
        render(
            arch,
            &data[offset..],
            h.sh_addr + offset as u64,
            code,
            &mut out,
        )?;
        write_fd(1, out.as_bytes())?;
        out.clear();
    }
    if found.contains(&false) {
        return Err("objdump: requested section not found".into());
    }
    Ok(())
}

pub fn run(args: &[&[u8]]) -> Result<(), String> {
    match args {
        [b"--version" | b"-V"] => {
            return write_fd(
                1,
                concat!("Rustbox objdump ", env!("CARGO_PKG_VERSION"), "\n").as_bytes(),
            );
        }
        [b"--help"] => return write_fd(1, b"objdump -d [-j SECTION] [-M intel] [FILE...]\n"),
        _ => (),
    }
    let mut inputs = Vec::new();
    let mut sections = Vec::new();
    let mut enabled = false;
    let mut options = true;
    let mut args = args.iter().copied();
    while let Some(arg) = args.next() {
        match arg {
            b"--" if options => options = false,
            b"-d" | b"--disassemble" if options => enabled = true,
            b"-j" | b"--section" if options => {
                sections.push(args.next().ok_or("objdump: expected section")?)
            }
            b"-M" if options && args.next() == Some(b"intel") => (),
            b"-Mintel" if options => (),
            [b'-', ..] if options => return Err("objdump: unsupported option".into()),
            _ => inputs.push(arg),
        }
    }
    if !enabled {
        return Err("usage: objdump -d [-j SECTION] [FILE...]".into());
    }
    if inputs.is_empty() {
        inputs.push(b"a.out");
    }
    rustbox_sys::each_elf(&inputs, |name, data| disassemble(name, data, &sections))
}
