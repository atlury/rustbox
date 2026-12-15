#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;

use alloc::{
    string::{String, ToString},
    vec::Vec,
};
use binbun_x86::Mode;
use core::fmt::Write;
use elf::{abi::*, endian::EndianParse};
use fARM64::{
    Decoder as ArmDecoder, DecoderOptions, Instruction as ArmInsn,
    format::GnuFormatter,
};
use rustbox_sys::write_fd;

#[derive(Clone, Copy)]
enum Arch {
    AArch64,
    X86(Mode),
}

const HEX: &[u8; 16] = b"0123456789abcdef";

#[inline]
fn push_hex_byte(out: &mut String, b: u8) {
    out.push(HEX[(b >> 4) as usize] as char);
    out.push(HEX[(b & 0xf) as usize] as char);
}

#[inline]
fn push_addr_prefix(out: &mut String, mut address: u64) {
    let mut buf = [b' '; 20];
    let mut i = 18;
    if address == 0 {
        i -= 1;
        buf[i] = b'0';
    } else {
        while address != 0 {
            i -= 1;
            buf[i] = HEX[(address & 0xf) as usize];
            address >>= 4;
        }
    }
    let start = i.min(10);
    buf[18] = b':';
    buf[19] = b'\t';
    if let Ok(s) = core::str::from_utf8(&buf[start..20]) {
        out.push_str(s);
    }
}

fn emit_raw_bytes(raw: &[u8], out: &mut String) {
    out.push_str("\t.byte ");
    for (i, &b) in raw.iter().enumerate() {
        if i != 0 {
            out.push_str(", ");
        }
        out.push_str("0x");
        push_hex_byte(out, b);
    }
    out.push('\n');
}

fn render(arch: Arch, bytes: &[u8], base: u64, code: bool, out: &mut String) -> Result<(), String> {
    match arch {
        Arch::AArch64 => {
            let fmt = GnuFormatter::new();
            let mut dec = ArmDecoder::new(bytes, base, DecoderOptions::NONE);
            let mut insn = ArmInsn::default();
            let mut offset = 0;
            while offset < bytes.len() {
                let address = base + offset as u64;
                let end = (offset + 4).min(bytes.len());
                let raw = &bytes[offset..end];
                push_addr_prefix(out, address);
                for &b in raw {
                    push_hex_byte(out, b);
                    out.push(' ');
                }
                if code && raw.len() == 4 {
                    dec.decode_into(&mut insn);
                    if !insn.is_invalid() {
                        out.push('\t');
                        fmt.format_into(&insn, out);
                        out.push('\n');
                    } else {
                        emit_raw_bytes(raw, out);
                    }
                } else {
                    emit_raw_bytes(raw, out);
                }
                if out.len() >= 16384 {
                    write_fd(1, out.as_bytes())?;
                    out.clear();
                }
                offset = end;
            }
        }
        Arch::X86(mode) => {
            let mut decoder = binbun_x86::Decoder::new(bytes, mode, base);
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
                push_addr_prefix(out, address);
                let raw = &bytes[offset..end];
                for &b in raw {
                    push_hex_byte(out, b);
                    out.push(' ');
                }
                if let Some(insn) = insn {
                    out.push('\t');
                    write!(out, "{}", insn.intel(address))
                        .map_err(|_| "objdump: formatting instruction")?;
                    out.push('\n');
                } else {
                    emit_raw_bytes(raw, out);
                }
                if out.len() >= 16384 {
                    write_fd(1, out.as_bytes())?;
                    out.clear();
                }
                offset = end;
            }
        }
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
    let mut scan_budget = 256 * 1024 * 1024usize;
    let mut raw_mappings: Vec<((usize, u64), usize, bool)> = Vec::new();
    if matches!(arch, Arch::AArch64)
        && let Some((table, sym_names)) = file.symbol_table().map_err(err)?
    {
        for (seq, symbol) in table.into_iter().enumerate() {
            if symbol.st_bind() != STB_LOCAL || symbol.st_symtype() != STT_NOTYPE {
                continue;
            }
            let name = sym_names.get_raw(symbol.st_name as usize).map_err(err)?;
            scan_budget = scan_budget
                .checked_sub(name.len() + 1)
                .ok_or("ELF name scan exceeds 256 MiB")?;
            let code = match name.split(|&b| b == b'.').next() {
                Some(b"$d") => false,
                Some(b"$x") => true,
                _ => continue,
            };
            if symbol.st_shndx == SHN_XINDEX {
                return Err("objdump: extended mapping-symbol index unsupported".into());
            }
            raw_mappings.push(((usize::from(symbol.st_shndx), symbol.st_value), seq, code));
        }
    }
    raw_mappings.sort_unstable_by_key(|&(k, seq, _)| (k, seq));
    let mut mappings: Vec<((usize, u64), bool)> = Vec::with_capacity(raw_mappings.len());
    for (k, _, code) in raw_mappings {
        if let Some(last) = mappings.last_mut()
            && last.0 == k
        {
            last.1 = code;
        } else {
            mappings.push((k, code));
        }
    }
    let mut found = alloc::vec![false; selected.len()];
    let mut out = String::with_capacity(16_640);
    write_fd(1, path)?;
    write_fd(1, b":\n")?;
    for i in 0..headers.len() {
        let h = headers.get(i).map_err(err)?;
        let name = names.get_raw(h.sh_name as usize).map_err(err)?;
        scan_budget = scan_budget
            .checked_sub(name.len() + 1)
            .ok_or("ELF name scan exceeds 256 MiB")?;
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
        let lo = mappings.partition_point(|&(k, _)| k < (i, 0));
        let hi = mappings[lo..].partition_point(|&(k, _)| k <= (i, u64::MAX));
        for &((_, address), next_code) in &mappings[lo..lo + hi] {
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

enum Report {
    Relocations,
    Sections,
    File,
}

fn report(path: &[u8], bytes: &[u8], selected: &[&[u8]], mode: Report) -> Result<(), String> {
    use rustbox_core::symbols::{section_index, table, table_indices};
    let file = rustbox_core::read_elf(bytes)?;
    let parse = |error: elf::ParseError| error.to_string();
    let word = if file.ehdr.class == elf::file::Class::ELF64 {
        8
    } else {
        4
    };
    let digits = word as usize * 2;
    let format = match (file.ehdr.e_machine, word, file.ehdr.endianness.is_little()) {
        (EM_386, 4, true) => "elf32-i386",
        (EM_X86_64, 4, true) => "elf32-x86-64",
        (EM_X86_64, 8, true) => "elf64-x86-64",
        (EM_AARCH64, 8, true) => "elf64-littleaarch64",
        (EM_AARCH64, 8, false) => "elf64-bigaarch64",
        _ => return Err("objdump: unsupported ELF format".into()),
    };
    write_fd(1, b"\n")?;
    write_fd(1, path)?;
    write_fd(1, b":     file format ")?;
    write_fd(1, format.as_bytes())?;
    write_fd(1, b"\n")?;
    if matches!(mode, Report::File) {
        let arch = match file.ehdr.e_machine {
            EM_386 => "i386",
            EM_X86_64 if word == 4 => "i386:x64-32",
            EM_X86_64 => "i386:x86-64",
            _ => "aarch64",
        };
        return write_fd(1, alloc::format!("architecture: {arch}\nstart address 0x{:0digits$x}\n", file.ehdr.e_entry).as_bytes());
    }
    let (headers, names) = file.section_headers_with_strtab().map_err(parse)?;
    let headers = headers.ok_or("objdump: missing sections")?;
    let names = names.ok_or("objdump: missing section names")?;
    for section in selected {
        if !headers.iter().any(|h| {
            names
                .get_raw(h.sh_name as usize)
                .is_ok_and(|name| name == *section)
        }) {
            return Err("objdump: requested section not found".into());
        }
    }
    if matches!(mode, Report::Sections) {
        let mut buf = Vec::with_capacity(4096);
        let mut field = String::with_capacity(96);
        buf.extend_from_slice(b"\nSections:\nIdx Name Size VMA LMA File off Algn\n");
        let mut index = 0;
        for h in headers {
            if matches!(h.sh_type, SHT_NULL | SHT_SYMTAB | SHT_SYMTAB_SHNDX)
                || (h.sh_flags & u64::from(SHF_ALLOC) == 0
                    && matches!(h.sh_type, SHT_REL | SHT_RELA | SHT_STRTAB))
            {
                continue;
            }
            let name = names.get_raw(h.sh_name as usize).map_err(parse)?;
            if selected.is_empty() || selected.contains(&name) {
                let align = h.sh_addralign.max(1);
                if !align.is_power_of_two() {
                    return Err("objdump: invalid section alignment".into());
                }
                let mut lma = h.sh_addr;
                if h.sh_flags & u64::from(SHF_ALLOC) != 0 && let Some(segments) = file.segments() {
                    for p in segments {
                        if p.p_type == PT_LOAD && let Some(off) = h.sh_addr.checked_sub(p.p_vaddr)
                            && off < p.p_memsz && h.sh_size <= p.p_memsz - off
                        {
                            lma = p.p_paddr.checked_add(off).ok_or("objdump: load address overflow")?;
                            break;
                        }
                    }
                }
                field.clear();
                let _ = write!(field, "{index:3} ");
                buf.extend_from_slice(field.as_bytes());
                buf.extend_from_slice(name);
                field.clear();
                let _ = write!(
                    field,
                    " {:08x} {:0digits$x} {:0digits$x} {:08x} 2**{}\n",
                    h.sh_size,
                    h.sh_addr,
                    lma,
                    h.sh_offset,
                    align.trailing_zeros()
                );
                buf.extend_from_slice(field.as_bytes());
                if buf.len() >= 16384 {
                    write_fd(1, &buf)?;
                    buf.clear();
                }
            }
            index += 1;
        }
        if !buf.is_empty() {
            write_fd(1, &buf)?;
        }
        return Ok(());
    }
    let mut line = Vec::new();
    let mut field = String::new();
    for section in headers {
        if !matches!(section.sh_type, SHT_REL | SHT_RELA)
            || section.sh_info == 0
            || section.sh_size == 0
        {
            continue;
        }
        let target = headers.get(section.sh_info as usize).map_err(parse)?;
        let name = names.get_raw(target.sh_name as usize).map_err(parse)?;
        if !selected.is_empty() && !selected.contains(&name) {
            continue;
        }
        let rela = section.sh_type == SHT_RELA;
        let width = word * if rela { 3 } else { 2 };
        if section.sh_flags & u64::from(SHF_COMPRESSED) != 0 {
            return Err("objdump: compressed relocation table".into());
        }
        if section.sh_entsize != width || section.sh_size % width != 0 {
            return Err("objdump: invalid relocation entry size".into());
        }
        let linked = headers.get(section.sh_link as usize).map_err(parse)?;
        if linked.sh_type == SHT_DYNSYM {
            continue;
        }
        let (symbols, strings) = table(&file, &linked)?;
        let mut indices = None;
        write_fd(1, b"\nRELOCATION RECORDS FOR [")?;
        write_fd(1, name)?;
        write_fd(
            1,
            if word == 8 {
                b"]:\nOFFSET           TYPE              VALUE\n"
            } else {
                b"]:\nOFFSET   TYPE              VALUE\n"
            },
        )?;
        let mut row = |offset: u64, typ: u32, ordinal: u32, addend: i64| -> Result<(), String> {
            let ordinal = ordinal as usize;
            let symbol = symbols.get(ordinal).map_err(parse)?;
            let mut name = strings.get_raw(symbol.st_name as usize).map_err(parse)?;
            if name.is_empty() && symbol.st_symtype() == STT_SECTION {
                if symbol.st_shndx == SHN_XINDEX && indices.is_none() {
                    indices =
                        table_indices(&file, &headers, section.sh_link as usize, symbols.len())?;
                }
                let index = section_index(&file, ordinal, symbol.st_shndx, indices)?;
                name = names
                    .get_raw(headers.get(index as usize).map_err(parse)?.sh_name as usize)
                    .map_err(parse)?;
            }
            let offset = if file.ehdr.e_type == ET_REL {
                offset
            } else {
                offset
                    .checked_sub(target.sh_addr)
                    .ok_or("objdump: relocation below section address")?
            };
            let kind = rustbox_core::reloc::name(file.ehdr.e_machine, typ);
            field.clear();
            write!(field, "{offset:0digits$x} {kind:<16}  ")
                .map_err(|_| "objdump: formatting relocation")?;
            line.extend_from_slice(field.as_bytes());
            line.extend_from_slice(if name.is_empty() { b"*ABS*" } else { name });
            if addend != 0 {
                field.clear();
                let sign = if addend < 0 { '-' } else { '+' };
                write!(field, "{sign}0x{:0digits$x}", addend.unsigned_abs())
                    .map_err(|_| "objdump: formatting addend")?;
                line.extend_from_slice(field.as_bytes());
            }
            line.push(b'\n');
            if line.len() >= 16384 {
                write_fd(1, &line)?;
                line.clear();
            }
            Ok(())
        };
        if rela {
            for r in file.section_data_as_relas(&section).map_err(parse)? {
                row(r.r_offset, r.r_type, r.r_sym, r.r_addend)?;
            }
        } else {
            for r in file.section_data_as_rels(&section).map_err(parse)? {
                row(r.r_offset, r.r_type, r.r_sym, 0)?;
            }
        }
        write_fd(1, &line)?;
        write_fd(1, b"\n")?;
        line.clear();
    }
    write_fd(1, b"\n")
}

pub fn run(args: &[&[u8]]) -> Result<(), String> {
    match args {
        [b"--version" | b"-V"] => {
            return write_fd(
                1,
                concat!("Rustbox objdump ", env!("CARGO_PKG_VERSION"), "\n").as_bytes(),
            );
        }
        [b"--help"] => return write_fd(1, b"objdump -d|-r|-h|-f [-j SECTION] [-M intel] [FILE...]\n"),
        _ => (),
    }
    let mut inputs = Vec::new();
    let mut sections = Vec::new();
    let mut decode = false;
    let mut relocs = false;
    let mut headers = false;
    let mut file = false;
    let mut options = true;
    let mut args = args.iter().copied();
    while let Some(arg) = args.next() {
        match arg {
            b"--" if options => options = false,
            b"-d" | b"--disassemble" if options => decode = true,
            b"-r" | b"--reloc" if options => relocs = true,
            b"-f" | b"--file-headers" if options => file = true,
            b"-h" | b"--section-headers" | b"--headers" if options => headers = true,
            b"-j" | b"--section" if options => {
                sections.push(args.next().ok_or("objdump: expected section")?)
            }
            b"-M" if options && args.next() == Some(b"intel") => (),
            b"-Mintel" if options => (),
            [b'-', ..] if options => return Err("objdump: unsupported option".into()),
            _ => inputs.push(arg),
        }
    }
    if decode as u8 + relocs as u8 + headers as u8 + file as u8 != 1 || (file && !sections.is_empty()) {
        return Err("usage: objdump -d|-r|-h|-f [-j SECTION] [FILE...]".into());
    }
    if inputs.is_empty() {
        inputs.push(b"a.out");
    }
    rustbox_sys::rewrite::elf_reports(&inputs, |name, data| {
        if decode {
            return disassemble(name, data, &sections);
        }
        let mode = if file { Report::File } else if headers { Report::Sections } else { Report::Relocations };
        report(name, data, &sections, mode)
    })
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    extern crate std;
    use super::*;
    use std::{env, fs, process::Command};

    #[test]
    fn invalid_relocation_tables() {
        let dir = env::temp_dir().join(alloc::format!("objdump-tables-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("input.s"), ".data\n.quad external+8\n").unwrap();
        assert!(
            Command::new("as")
                .current_dir(&dir)
                .args(["input.s", "-o", "input.o"])
                .status()
                .unwrap()
                .success()
        );
        let bytes = fs::read(dir.join("input.o")).unwrap();
        fs::remove_dir_all(dir).unwrap();
        let elf = rustbox_core::read_elf(&bytes).unwrap();
        let section = elf.section_header_by_name(".rela.data").unwrap().unwrap();
        let ordinal = elf
            .section_headers()
            .unwrap()
            .iter()
            .position(|h| h.sh_name == section.sh_name)
            .unwrap();
        let header = elf.ehdr.e_shoff as usize + ordinal * usize::from(elf.ehdr.e_shentsize);
        let selected: &[&[u8]] = &[b".data"];
        report(b"input.o", &bytes, selected, Report::Relocations).unwrap();
        // ELF64 sh_link, sh_entsize and the symbol-index half of Elf64_Rela.r_info.
        for (offset, value) in [
            (header + 40, 0u32),
            (header + 56, 1),
            (section.sh_offset as usize + 12, u32::MAX),
        ] {
            let mut bad = bytes.clone();
            bad[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
            assert!(report(b"input.o", &bad, selected, Report::Relocations).is_err());
        }
    }
}
