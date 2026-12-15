#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;
mod addr2line;
mod dwarf_line;
pub use addr2line::addr2line;
use alloc::{
    format,
    string::{String, ToString},
    vec::Vec,
};
use elf::{
    ElfBytes,
    abi::*,
    endian::{AnyEndian, EndianParse},
    file::Class,
    to_str::*,
};
use rustbox_core::{reloc, symbols::table};
use rustbox_sys::write_fd;
type Result<T> = core::result::Result<T, String>;
fn err(e: elf::ParseError) -> String {
    e.to_string()
}
fn text(s: Option<&str>) -> &str {
    s.and_then(|s| s.split_once('_').map(|(_, x)| x))
        .unwrap_or("UNKNOWN")
}

#[derive(Default)]
struct Options<'a> {
    dump: Vec<(bool, &'a [u8])>,
    header: bool,
    sections: bool,
    programs: bool,
    symbols: bool,
    dynsyms: bool,
    relocs: bool,
    dynamic: bool,
    notes: bool,
}
pub fn run(args: &[&[u8]]) -> Result<()> {
    let mut opt = Options::default();
    let mut files = Vec::new();
    let mut flags = true;
    let mut args = args.iter().copied();
    while let Some(arg) = args.next() {
        if arg == b"--" && flags {
            flags = false;
            continue;
        }
        if !flags || !arg.starts_with(b"-") {
            files.push(arg);
            continue;
        }
        if let Some((hex, section)) = match arg {
            b"-p" | b"--string-dump" | b"-x" | b"--hex-dump" => Some((
                matches!(arg, b"-x" | b"--hex-dump"),
                args.next()
                    .ok_or("readelf: expected section name or number")?,
            )),
            [b'-', kind @ (b'p' | b'x'), tail @ ..] => Some((*kind == b'x', tail)),
            _ => arg
                .strip_prefix(b"--hex-dump=")
                .map(|s| (true, s))
                .or_else(|| arg.strip_prefix(b"--string-dump=").map(|s| (false, s))),
        } {
            if section.is_empty() {
                return Err("readelf: empty section selector".into());
            }
            opt.dump.push((hex, section));
            continue;
        }
        let opts = match arg {
            b"--file-header" => &b"h"[..],
            b"--section-headers" | b"--sections" => b"S",
            b"--program-headers" | b"--segments" => b"l",
            b"--headers" => b"e",
            b"--symbols" | b"--syms" => b"s",
            b"--dyn-syms" => {
                opt.dynsyms = true;
                continue;
            }
            b"--relocs" => b"r",
            b"--dynamic" => b"d",
            b"--notes" => b"n",
            b"--wide" => b"W",
            [b'-', tail @ ..] => tail,
            _ => return Err("readelf: unsupported option".into()),
        };
        for flag in opts {
            match flag {
                b'h' => opt.header = true,
                b'S' => opt.sections = true,
                b'l' => opt.programs = true,
                b'e' => {
                    opt.header = true;
                    opt.sections = true;
                    opt.programs = true;
                }
                b's' => opt.symbols = true,
                b'r' => opt.relocs = true,
                b'd' => opt.dynamic = true,
                b'n' => opt.notes = true,
                b'W' => (),
                _ => return Err("readelf: unsupported option".into()),
            }
        }
    }
    if files.is_empty()
        || !(opt.header
            || opt.sections
            || opt.programs
            || opt.symbols
            || opt.dynsyms
            || opt.relocs
            || opt.notes
            || opt.dynamic
            || !opt.dump.is_empty())
    {
        return Err("usage: readelf -h|-S|-l|-s|-r|-d FILE...".into());
    }
    rustbox_sys::each_elf(&files, |name, data| {
        if files.len() > 1 {
            write_fd(1, b"\nFile: ")?;
            write_fd(1, name)?;
            write_fd(1, b"\n")?;
        }
        if data.starts_with(b"!<arch>\n") {
            rustbox_core::archive::walk(data, &mut |_, member_name, _, contents| {
                write_fd(1, b"\nFile: ")?;
                write_fd(1, name)?;
                write_fd(1, b"(")?;
                write_fd(1, member_name)?;
                write_fd(1, b")\n")?;
                inspect(contents.ok_or("archive member missing")?, &opt)
            })?;
            Ok(())
        } else {
            inspect(data, &opt)
        }
    })
}

fn inspect<'a>(data: &'a [u8], o: &Options) -> Result<()> {
    let file = rustbox_core::read_elf(data)?;
    let h = &file.ehdr;
    let wide = h.class == Class::ELF64;
    let digits = if wide { 16 } else { 8 };
    let (sections, names) = file.section_headers_with_strtab().map_err(err)?;
    if o.header {
        file_header(&file, data)?;
    }
    if o.programs {
        if let Some(programs) = file.segments() {
            write_fd(
                1,
                b"Program Headers:\n  Type Offset VirtAddr PhysAddr FileSiz MemSiz Flg Align\n",
            )?;
            for p in programs {
                let flags = [
                    if p.p_flags & PF_R != 0 { 'R' } else { ' ' },
                    if p.p_flags & PF_W != 0 { 'W' } else { ' ' },
                    if p.p_flags & PF_X != 0 { 'E' } else { ' ' },
                ];
                write_fd(
                    1,
                    format!(
                        "  {:<14} {:#08x} {:#018x} {:#018x} {:#08x} {:#08x} {}{}{} {:#x}\n",
                        text(p_type_to_str(p.p_type)),
                        p.p_offset,
                        p.p_vaddr,
                        p.p_paddr,
                        p.p_filesz,
                        p.p_memsz,
                        flags[0],
                        flags[1],
                        flags[2],
                        p.p_align
                    )
                    .as_bytes(),
                )?;
            }
        } else {
            write_fd(1, b"\nThere are no program headers in this file.\n")?;
        }
    }
    let mut found_reloc = false;
    let mut found_dynamic = false;
    if o.sections {
        write_fd(
            1,
            b"Section Headers:\n  [Nr] Name Type Address Off Size ES Flg Lk Inf Al\n",
        )?;
    }
    struct OutBuf(Vec<u8>);
    impl OutBuf {
        fn emit(&mut self, bytes: &[u8]) -> Result<()> {
            if bytes.len() + self.0.len() > 16384 {
                write_fd(1, &self.0)?;
                self.0.clear();
            }
            if bytes.len() > 16384 {
                return write_fd(1, bytes);
            }
            self.0.extend_from_slice(bytes);
            Ok(())
        }
        fn fmt(&mut self, args: core::fmt::Arguments<'_>) -> Result<()> {
            if self.0.len() + 256 > 16384 {
                write_fd(1, &self.0)?;
                self.0.clear();
            }
            core::fmt::Write::write_fmt(self, args).map_err(|_| "format error".into())
        }
        fn flush(&mut self) -> Result<()> {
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
    let mut out = OutBuf(Vec::with_capacity(16384));
    let mut shown = alloc::vec![false;o.dump.len()];
    if let Some(headers) = sections {
        let scan_budget = core::cell::Cell::new(256 * 1024 * 1024usize);
        let charge = |s: &[u8]| -> Result<()> {
            scan_budget.set(
                scan_budget
                    .get()
                    .checked_sub(s.len() + 1)
                    .ok_or("ELF name scan exceeds 256 MiB")?,
            );
            Ok(())
        };
        let section_name = |n: u32| -> Result<&[u8]> {
            if n == 0 {
                Ok(b"")
            } else {
                let s = names
                    .as_ref()
                    .ok_or("missing section names")?
                    .get_raw(n as usize)
                    .map_err(err)?;
                charge(s)?;
                Ok(s)
            }
        };
        let mut cached_indices = None;
        let mut symbol_index = |table, count, ordinal, stored| -> Result<u32> {
            if stored != SHN_XINDEX {
                return Ok(u32::from(stored));
            }
            let bytes = match cached_indices {
                Some((t, data)) if t == table => data,
                _ => {
                    let data = rustbox_core::symbols::table_indices(&file, &headers, table, count)?;
                    cached_indices = Some((table, data));
                    data
                }
            };
            let index = rustbox_core::symbols::section_index(&file, ordinal, stored, bytes)?;
            if index == 0 || index as usize >= headers.len() {
                return Err("invalid extended symbol section index".into());
            }
            Ok(index)
        };
        let symbol_name = |sym: &elf::symbol::Symbol,
                           index: u32,
                           strs: elf::string_table::StringTable<'a>|
         -> Result<&'a [u8]> {
            let name = strs.get_raw(sym.st_name as usize).map_err(err)?;
            charge(name)?;
            if name.is_empty()
                && sym.st_symtype() == STT_SECTION
                && (sym.st_shndx < SHN_LORESERVE || sym.st_shndx == SHN_XINDEX)
            {
                section_name(headers.get(index as usize).map_err(err)?.sh_name)
            } else {
                Ok(name)
            }
        };
        for idx in 0..headers.len() {
            let s = headers.get(idx).map_err(err)?;
            let name = section_name(s.sh_name)?;
            if o.notes && s.sh_type == SHT_NOTE {
                use elf::note::Note;
                let (bytes, compression) = file.section_data(&s).map_err(err)?;
                if compression.is_some() || !matches!(s.sh_addralign, 1 | 2 | 4 | 8) {
                    return Err("unsupported ELF note layout".into());
                }
                out.emit(b"\nDisplaying notes found in: ")?;
                out.emit(name)?;
                out.emit(b"\n")?;
                let mut pos = 0;
                while pos < bytes.len() {
                    let note = Note::parse_at(h.endianness, h.class, s.sh_addralign.max(4) as usize,
                        &mut pos, bytes).map_err(err)?;
                    match note {
                        Note::GnuAbiTag(t) => out.fmt(format_args!(" GNU NT_GNU_ABI_TAG OS {} ABI {}.{}.{}", t.os, t.major, t.minor, t.subminor))?,
                        Note::GnuBuildId(id) => {
                            out.emit(b" GNU NT_GNU_BUILD_ID Build ID: ")?;
                            const HEX: &[u8; 16] = b"0123456789abcdef";
                            for &byte in id.0 {
                                out.emit(&[HEX[(byte >> 4) as usize], HEX[(byte & 0xf) as usize]])?;
                            }
                        }
                        Note::Unknown(n) if n.name == ELF_NOTE_GNU && n.n_type == NT_GNU_PROPERTY_TYPE_0 => {
                            out.emit(b" GNU NT_GNU_PROPERTY_TYPE_0")?;
                            let align = if wide { 8 } else { 4 };
                            let mut i = 0;
                            while i < n.desc.len() {
                                let kind = h.endianness.parse_u32_at(&mut i, n.desc).map_err(err)?;
                                let len = h.endianness.parse_u32_at(&mut i, n.desc).map_err(err)? as usize;
                                let end = i + len;
                                let value = n.desc.get(i..end).ok_or("truncated GNU property")?;
                                if h.e_machine == EM_AARCH64 && kind == GNU_PROPERTY_AARCH64_FEATURE_1_AND {
                                    if len != 4 { return Err("invalid AArch64 feature property".into()); }
                                    let flags = h.endianness.parse_u32_at(&mut 0, value).map_err(err)?;
                                    out.emit(b" AArch64 feature:")?;
                                    if flags & GNU_PROPERTY_AARCH64_FEATURE_1_BTI != 0 { out.emit(b" BTI")?; }
                                    if flags & GNU_PROPERTY_AARCH64_FEATURE_1_PAC != 0 { out.emit(b" PAC")?; }
                                } else {
                                    out.fmt(format_args!(" property {kind:#x} ({len} bytes)"))?;
                                }
                                i = end.next_multiple_of(align);
                                if i > n.desc.len() { return Err("truncated GNU property padding".into()); }
                            }
                        }
                        Note::Unknown(n) => {
                            out.emit(n.name.strip_suffix(&[0]).unwrap_or(n.name))?;
                            out.fmt(format_args!(" unknown note type {:#x} ({} bytes)", n.n_type, n.desc.len()))?;
                        }
                    }
                    out.emit(b"\n")?;
                }
            }
            for (slot, &(hex, key)) in o.dump.iter().enumerate() {
                let number = core::str::from_utf8(key)
                    .ok()
                    .and_then(|s| s.parse::<usize>().ok());
                if number.map_or(name == key, |n| n == idx) {
                    let (bytes, compression) = file.section_data(&s).map_err(err)?;
                    if compression.is_some() {
                        return Err("compressed section dumps unsupported".into());
                    }
                    dump_section(hex, name, s.sh_addr, bytes, &mut |b| out.emit(b))?;
                    shown[slot] = true;
                }
            }
            if o.sections {
                let mut flags_buf = [0u8; 10];
                let mut flen = 0usize;
                for (mask, c) in [
                    (SHF_WRITE, b'W'),
                    (SHF_ALLOC, b'A'),
                    (SHF_EXECINSTR, b'X'),
                    (SHF_MERGE, b'M'),
                    (SHF_STRINGS, b'S'),
                    (SHF_INFO_LINK, b'I'),
                    (SHF_LINK_ORDER, b'L'),
                    (SHF_GROUP, b'G'),
                    (SHF_TLS, b'T'),
                    (SHF_COMPRESSED, b'C'),
                ] {
                    if s.sh_flags & u64::from(mask) != 0 {
                        flags_buf[flen] = c;
                        flen += 1;
                    }
                }
                let flags = core::str::from_utf8(&flags_buf[..flen]).unwrap_or("");
                out.fmt(format_args!("  [{idx:2}] {:<17} {:<15} {:0digits$x} {:06x} {:06x} {:02x} {:>3} {:2} {:3} {:2}\n",String::from_utf8_lossy(name),text(sh_type_to_str(s.sh_type)),s.sh_addr,s.sh_offset,s.sh_size,s.sh_entsize,flags,s.sh_link,s.sh_info,s.sh_addralign))?;
            }
            if (o.symbols && s.sh_type == SHT_SYMTAB)
                || (o.dynsyms || o.symbols) && s.sh_type == SHT_DYNSYM
            {
                let (syms, strs) = table(&file, &s)?;
                out.fmt(format_args!("\nSymbol table '{}' contains {} entries:\n   Num:    Value          Size Type    Bind   Vis      Ndx Name\n",String::from_utf8_lossy(name),syms.len()))?;
                for i in 0..syms.len() {
                    let sym = syms.get(i).map_err(err)?;
                    let index = symbol_index(idx, syms.len(), i, sym.st_shndx)?;
                    let mut ndx_buf = [0u8; 16];
                    let ndx: &str = match sym.st_shndx {
                        SHN_UNDEF => "UND",
                        SHN_ABS => "ABS",
                        SHN_COMMON => "COM",
                        _ => {
                            let mut n = index;
                            let mut p = 16usize;
                            if n == 0 {
                                p -= 1;
                                ndx_buf[p] = b'0';
                            } else {
                                while n > 0 {
                                    p -= 1;
                                    ndx_buf[p] = b'0' + (n % 10) as u8;
                                    n /= 10;
                                }
                            }
                            core::str::from_utf8(&ndx_buf[p..]).unwrap_or("")
                        }
                    };
                    let symname = symbol_name(&sym, index, strs)?;
                    out.fmt(format_args!(
                        "{i:6}: {:0digits$x} {:5} {:7} {:6} {:8} {ndx:>3} ",
                        sym.st_value,
                        sym.st_size,
                        if sym.st_symtype() == STT_GNU_IFUNC {
                            "IFUNC"
                        } else {
                            text(st_symtype_to_str(sym.st_symtype()))
                        },
                        if sym.st_bind() == STB_GNU_UNIQUE {
                            "UNIQUE"
                        } else {
                            text(st_bind_to_str(sym.st_bind()))
                        },
                        text(st_vis_to_str(sym.st_vis()))
                    ))?;
                    out.emit(symname)?;
                    out.emit(b"\n")?;
                }
            }
            if o.relocs && matches!(s.sh_type, SHT_REL | SHT_RELA) {
                found_reloc = true;
                let (syms, strs) = table(&file, &headers.get(s.sh_link as usize).map_err(err)?)?;
                let rela = s.sh_type == SHT_RELA;
                let width = (if wide { 8 } else { 4 }) * (if rela { 3 } else { 2 });
                if s.sh_entsize != width || s.sh_size % width != 0 {
                    return Err("invalid relocation entry size".into());
                }
                out.fmt(format_args!(
                    "\nRelocation section '{}' at offset {:#x} contains {} entries:\n",
                    String::from_utf8_lossy(name),
                    s.sh_offset,
                    s.sh_size / width
                ))?;
                let mut row = |offset: u64, sym: u32, typ: u32, add: Option<i64>| -> Result<()> {
                    let symdata = syms.get(sym as usize).map_err(err)?;
                    let info = (u64::from(sym) << (if wide { 32 } else { 8 })) | u64::from(typ);
                    let rname = reloc::name(h.e_machine, typ);
                    let index = symbol_index(
                        s.sh_link as usize,
                        syms.len(),
                        sym as usize,
                        symdata.st_shndx,
                    )?;
                    let symbol = symbol_name(&symdata, index, strs)?;
                    out.fmt(format_args!(
                        "{offset:0digits$x}  {info:0digits$x} {rname:<22} {:0digits$x} ",
                        symdata.st_value
                    ))?;
                    out.emit(symbol)?;
                    if let Some(a) = add {
                        out.fmt(format_args!(" {} {:x}", if a < 0 { '-' } else { '+' }, a.unsigned_abs()))?;
                    }
                    out.emit(b"\n")
                };
                if rela {
                    for r in file.section_data_as_relas(&s).map_err(err)? {
                        row(r.r_offset, r.r_sym, r.r_type, Some(r.r_addend))?;
                    }
                } else {
                    for r in file.section_data_as_rels(&s).map_err(err)? {
                        row(r.r_offset, r.r_sym, r.r_type, None)?;
                    }
                }
            }
            if o.relocs && s.sh_type == 19 {
                return Err("readelf: packed RELR relocations unsupported".into());
            }
            if o.dynamic && s.sh_type == SHT_DYNAMIC {
                found_dynamic = true;
                let strs = file
                    .section_data_as_strtab(&headers.get(s.sh_link as usize).map_err(err)?)
                    .map_err(err)?;
                let table = file
                    .dynamic()
                    .map_err(err)?
                    .ok_or("missing dynamic table")?;
                out.fmt(format_args!("\nDynamic section at offset {:#x}:\n", s.sh_offset))?;
                for entry in table {
                    let tag = entry.d_tag;
                    let v = entry.d_val();
                    let label = match (h.e_machine, tag) {
                        (EM_AARCH64, DT_AARCH64_VARIANT_PCS) => "AARCH64_VARIANT_PCS",
                        _ => text(d_tag_to_str(tag)),
                    };
                    out.fmt(format_args!(" {tag:#018x} ({label}) "))?;
                    if matches!(tag, DT_NEEDED | DT_SONAME | DT_RPATH | DT_RUNPATH) {
                        let category = match tag {
                            DT_NEEDED => "Shared library",
                            DT_SONAME => "Library soname",
                            DT_RPATH => "Library rpath",
                            _ => "Library runpath",
                        };
                        out.fmt(format_args!("{category}: ["))?;
                        out.emit(strs.get_raw(v as usize).map_err(err)?)?;
                        out.emit(b"]\n")?;
                    } else {
                        out.fmt(format_args!("{v:#x}\n"))?;
                    }
                    if tag == DT_NULL {
                        break;
                    }
                }
            }
        }
    }
    out.flush()?;
    if shown.contains(&false) {
        return Err("readelf: requested section missing".into());
    }
    if o.relocs && !found_reloc {
        if file.dynamic().map_err(err)?.is_some_and(|entries| {
            entries
                .into_iter()
                .take_while(|d| d.d_tag != DT_NULL)
                .any(|d| {
                    matches!(d.d_tag, DT_RELSZ | DT_RELASZ | DT_PLTRELSZ | 35) && d.d_val() != 0
                })
        }) {
            return Err("readelf: dynamic relocations without section records".into());
        }
        write_fd(1, b"\nThere are no relocations in this file.\n")?;
    }
    if o.dynamic && !found_dynamic {
        if file.dynamic().map_err(err)?.is_some() {
            return Err("sectionless dynamic table unsupported".into());
        }
        write_fd(1, b"\nThere is no dynamic section in this file.\n")?;
    }
    Ok(())
}

fn file_header(file: &ElfBytes<'_, AnyEndian>, data: &[u8]) -> Result<()> {
    let h = &file.ehdr;
    let wide = h.class == Class::ELF64;
    let mut out = String::from("ELF Header:\n  Magic:   ");
    use core::fmt::Write;
    for b in &data[..16] {
        write!(out, "{b:02x} ").map_err(|_| "format header")?;
    }
    let machine = match h.e_machine {
        EM_X86_64 => "Advanced Micro Devices X86-64",
        EM_AARCH64 => "AArch64",
        _ => "Intel 80386",
    };
    let typ = match h.e_type {
        ET_REL => "REL (Relocatable file)",
        ET_EXEC => "EXEC (Executable file)",
        ET_DYN
            if file.dynamic().map_err(err)?.is_some_and(|t| {
                t.into_iter()
                    .take_while(|d| d.d_tag != DT_NULL)
                    .any(|d| d.d_tag == DT_FLAGS_1 && d.d_val() & DF_1_PIE as u64 != 0)
            }) =>
        {
            "DYN (Position-Independent Executable file)"
        }
        ET_DYN => "DYN (Shared object file)",
        ET_CORE => "CORE (Core file)",
        _ => "NONE",
    };
    let rows = [
        ("Class:", if wide { "ELF64" } else { "ELF32" }.into()),
        (
            "Data:",
            format!(
                "2's complement, {} endian",
                if h.endianness.is_little() {
                    "little"
                } else {
                    "big"
                }
            ),
        ),
        ("Version:", format!("{} (current)", h.version)),
        (
            "OS/ABI:",
            match h.osabi {
                ELFOSABI_NONE => "UNIX - System V",
                ELFOSABI_LINUX => "UNIX - GNU",
                other => e_osabi_to_str(other).unwrap_or("unknown"),
            }
            .into(),
        ),
        ("ABI Version:", h.abiversion.to_string()),
        ("Type:", typ.into()),
        ("Machine:", machine.into()),
        ("Version:", format!("{:#x}", h.version)),
        ("Entry point address:", format!("{:#x}", h.e_entry)),
        (
            "Start of program headers:",
            format!("{} (bytes into file)", h.e_phoff),
        ),
        (
            "Start of section headers:",
            format!("{} (bytes into file)", h.e_shoff),
        ),
        ("Flags:", format!("{:#x}", h.e_flags)),
        ("Size of this header:", format!("{} (bytes)", h.e_ehsize)),
        (
            "Size of program headers:",
            format!("{} (bytes)", h.e_phentsize),
        ),
        (
            "Number of program headers:",
            file.segments().map_or(0, |p| p.len()).to_string(),
        ),
        (
            "Size of section headers:",
            format!("{} (bytes)", h.e_shentsize),
        ),
        (
            "Number of section headers:",
            file.section_headers()
                .as_ref()
                .map_or(0, |s| s.len())
                .to_string(),
        ),
        (
            "Section header string table index:",
            if h.e_shstrndx == SHN_XINDEX {
                file.section_headers()
                    .as_ref()
                    .ok_or("missing extended index")?
                    .get(0)
                    .map_err(err)?
                    .sh_link
                    .to_string()
            } else {
                h.e_shstrndx.to_string()
            },
        ),
    ];
    out.push('\n');
    for (key, value) in rows {
        writeln!(out, "  {key:<35}{value}").map_err(|_| "format header")?;
    }
    write_fd(1, out.as_bytes())
}

fn dump_section(
    hex: bool,
    name: &[u8],
    base: u64,
    data: &[u8],
    emit: &mut impl FnMut(&[u8]) -> Result<()>,
) -> Result<()> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    emit(if hex {
        b"\nHex dump of section '"
    } else {
        b"\nString dump of section '"
    })?;
    emit(name)?;
    emit(b"':\n")?;
    if hex {
        for (i, row) in data.chunks(16).enumerate() {
            let address = base
                .checked_add((i * 16) as u64)
                .ok_or("section address overflow")?;
            // "  0x" (4) + addr (>=8) + ' ' (1) + 36 hex + up to 16 ascii + '\n'
            let mut line = [b' '; 80];
            line[0..4].copy_from_slice(b"  0x");
            let mut addr_tmp = [0u8; 16];
            let mut p = 16usize;
            let mut v = address;
            while v > 0 || 16 - p < 8 {
                p -= 1;
                addr_tmp[p] = HEX[(v & 0xf) as usize];
                v >>= 4;
            }
            let alen = 16 - p;
            line[4..4 + alen].copy_from_slice(&addr_tmp[p..]);
            let mut hp = 5 + alen;
            for group in row.chunks(4) {
                for &b in group {
                    line[hp] = HEX[(b >> 4) as usize];
                    line[hp + 1] = HEX[(b & 0xf) as usize];
                    hp += 2;
                }
                hp += 1;
            }
            let ap = 5 + alen + 36;
            for (j, &b) in row.iter().enumerate() {
                line[ap + j] = if (32..127).contains(&b) { b } else { b'.' };
            }
            line[ap + row.len()] = b'\n';
            emit(&line[..ap + row.len() + 1])?;
        }
    } else {
        let mut i = 0;
        while i < data.len() {
            if !(32..127).contains(&data[i]) {
                i += 1;
                continue;
            }
            let end = data[i..]
                .iter()
                .position(|&b| b == 0)
                .map_or(data.len(), |n| i + n);
            let mut hex_buf = [b' '; 16];
            let mut v = i;
            let mut p = 16usize;
            if v == 0 {
                p = 15;
                hex_buf[15] = b'0';
            } else {
                while v > 0 {
                    p -= 1;
                    hex_buf[p] = HEX[v & 0xf];
                    v >>= 4;
                }
            }
            let start = p.min(10);
            let w = 16 - start;
            let mut pfx = [b' '; 22];
            pfx[2] = b'[';
            pfx[3..3 + w].copy_from_slice(&hex_buf[start..16]);
            pfx[3 + w] = b']';
            emit(&pfx[..w + 6])?;
            for &b in &data[i..end] {
                match b {
                    32..=126 => emit(&[b])?,
                    b'\n' => emit(b"\\n")?,
                    _ => emit(&[b'\\', b'x', HEX[(b >> 4) as usize], HEX[(b & 0xf) as usize]])?,
                }
            }
            emit(b"\n")?;
            i = end + 1;
        }
    }
    emit(b"\n")
}
