// SPDX-License-Identifier: GPL-3.0-or-later

//! Clean-room `#![no_std]` `readelf` ELF32/ELF64 inspector.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::diag::format_error;
use rustbox_sys::Sys;

use crate::common::{emit_stderr, write_stdout_checked};

const READELF_HELP: &[u8] = b"Usage: readelf <option(s)> elf-file(s)\n\
Display information about the contents of ELF format files.\n\
\n\
  -a, --all                Equivalent to: -h -l -S -s -r -d -n -g\n\
  -h, --file-header        Display the ELF file header\n\
  -l, --program-headers    Display the program headers\n\
      --segments           An alias for --program-headers\n\
  -S, --section-headers    Display the sections' headers\n\
      --sections           An alias for --section-headers\n\
  -e, --headers            Equivalent to: -h -l -S\n\
  -s, --syms               Display the symbol table\n\
      --symbols            An alias for --syms\n\
      --dyn-syms           Display the dynamic symbol table\n\
  -n, --notes              Display the core notes (if present)\n\
  -r, --relocs             Display the relocations (if present)\n\
  -d, --dynamic            Display the dynamic section (if present)\n\
  -g, --section-groups     Display the section groups (if present)\n\
  -A, --arch-specific      Display architecture specific information\n\
  -x, --hex-dump=<sec>     Dump the contents of section <number|name> as bytes\n\
  -p, --string-dump=<sec>  Dump the contents of section <number|name> as strings\n\
  -W, --wide               Allow output width to exceed 80 characters\n\
  -H, --help               Display this information\n\
  -v, --version            Display the version number of readelf\n";

const READELF_VERSION: &[u8] = b"GNU readelf (rustbox) 2.43\n";

#[derive(Clone, Copy)]
struct ElfHeader {
    class64: bool,
    little: bool,
    osabi: u8,
    abiver: u8,
    e_type: u16,
    e_machine: u16,
    e_version: u32,
    e_entry: u64,
    e_phoff: u64,
    e_shoff: u64,
    e_flags: u32,
    e_ehsize: u16,
    e_phentsize: u16,
    e_phnum: u16,
    e_shentsize: u16,
    e_shnum: u16,
    e_shstrndx: u16,
}

#[derive(Clone, Copy)]
struct Phdr {
    p_type: u32,
    p_flags: u32,
    p_offset: u64,
    p_vaddr: u64,
    p_paddr: u64,
    p_filesz: u64,
    p_memsz: u64,
    p_align: u64,
}

#[derive(Clone, Copy)]
struct Shdr {
    sh_name: u32,
    sh_type: u32,
    sh_flags: u64,
    sh_addr: u64,
    sh_offset: u64,
    sh_size: u64,
    sh_link: u32,
    sh_info: u32,
    sh_addralign: u64,
    sh_entsize: u64,
}

#[inline]
fn r16(b: &[u8], off: usize, little: bool) -> Option<u16> {
    let s = b.get(off..off + 2)?;
    Some(if little {
        u16::from_le_bytes([s[0], s[1]])
    } else {
        u16::from_be_bytes([s[0], s[1]])
    })
}

#[inline]
fn r32(b: &[u8], off: usize, little: bool) -> Option<u32> {
    let s = b.get(off..off + 4)?;
    Some(if little {
        u32::from_le_bytes([s[0], s[1], s[2], s[3]])
    } else {
        u32::from_be_bytes([s[0], s[1], s[2], s[3]])
    })
}

#[inline]
fn r64(b: &[u8], off: usize, little: bool) -> Option<u64> {
    let s = b.get(off..off + 8)?;
    Some(if little {
        u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]])
    } else {
        u64::from_be_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]])
    })
}

fn cstr_at(tab: &[u8], off: u32) -> &[u8] {
    let start = off as usize;
    if start >= tab.len() {
        return b"";
    }
    let rel_end = tab[start..].iter().position(|&b| b == 0).unwrap_or(tab.len() - start);
    &tab[start..start + rel_end]
}

fn parse_elf_header(b: &[u8]) -> Result<ElfHeader, &'static str> {
    if b.len() < 52 || &b[..4] != b"\x7fELF" {
        return Err("Not an ELF file - it has the wrong magic bytes at the start");
    }
    let class64 = match b[4] {
        1 => false,
        2 => true,
        _ => return Err("Invalid ELF class"),
    };
    let little = match b[5] {
        1 => true,
        2 => false,
        _ => return Err("Invalid ELF data encoding"),
    };
    if class64 && b.len() < 64 {
        return Err("Truncated ELF64 header");
    }
    let e_type = r16(b, 16, little).ok_or("bad header")?;
    let e_machine = r16(b, 18, little).ok_or("bad header")?;
    let e_version = r32(b, 20, little).ok_or("bad header")?;
    if class64 {
        Ok(ElfHeader {
            class64: true,
            little,
            osabi: b[7],
            abiver: b[8],
            e_type,
            e_machine,
            e_version,
            e_entry: r64(b, 24, little).ok_or("bad header")?,
            e_phoff: r64(b, 32, little).ok_or("bad header")?,
            e_shoff: r64(b, 40, little).ok_or("bad header")?,
            e_flags: r32(b, 48, little).ok_or("bad header")?,
            e_ehsize: r16(b, 52, little).ok_or("bad header")?,
            e_phentsize: r16(b, 54, little).ok_or("bad header")?,
            e_phnum: r16(b, 56, little).ok_or("bad header")?,
            e_shentsize: r16(b, 58, little).ok_or("bad header")?,
            e_shnum: r16(b, 60, little).ok_or("bad header")?,
            e_shstrndx: r16(b, 62, little).ok_or("bad header")?,
        })
    } else {
        Ok(ElfHeader {
            class64: false,
            little,
            osabi: b[7],
            abiver: b[8],
            e_type,
            e_machine,
            e_version,
            e_entry: r32(b, 24, little).ok_or("bad header")? as u64,
            e_phoff: r32(b, 28, little).ok_or("bad header")? as u64,
            e_shoff: r32(b, 32, little).ok_or("bad header")? as u64,
            e_flags: r32(b, 36, little).ok_or("bad header")?,
            e_ehsize: r16(b, 40, little).ok_or("bad header")?,
            e_phentsize: r16(b, 42, little).ok_or("bad header")?,
            e_phnum: r16(b, 44, little).ok_or("bad header")?,
            e_shentsize: r16(b, 46, little).ok_or("bad header")?,
            e_shnum: r16(b, 48, little).ok_or("bad header")?,
            e_shstrndx: r16(b, 50, little).ok_or("bad header")?,
        })
    }
}

fn parse_phdrs(b: &[u8], eh: &ElfHeader) -> Vec<Phdr> {
    let mut out = Vec::new();
    let entsz = eh.e_phentsize as usize;
    let need = if eh.class64 { 56 } else { 32 };
    if eh.e_phoff == 0 || entsz < need {
        return out;
    }
    for i in 0..eh.e_phnum as usize {
        let Some(off) = usize::try_from(eh.e_phoff)
            .ok()
            .and_then(|base| base.checked_add(i.checked_mul(entsz)?))
        else {
            break;
        };
        if off + need > b.len() {
            break;
        }
        let le = eh.little;
        if eh.class64 {
            out.push(Phdr {
                p_type: r32(b, off, le).unwrap_or(0),
                p_flags: r32(b, off + 4, le).unwrap_or(0),
                p_offset: r64(b, off + 8, le).unwrap_or(0),
                p_vaddr: r64(b, off + 16, le).unwrap_or(0),
                p_paddr: r64(b, off + 24, le).unwrap_or(0),
                p_filesz: r64(b, off + 32, le).unwrap_or(0),
                p_memsz: r64(b, off + 40, le).unwrap_or(0),
                p_align: r64(b, off + 48, le).unwrap_or(0),
            });
        } else {
            out.push(Phdr {
                p_type: r32(b, off, le).unwrap_or(0),
                p_offset: r32(b, off + 4, le).unwrap_or(0) as u64,
                p_vaddr: r32(b, off + 8, le).unwrap_or(0) as u64,
                p_paddr: r32(b, off + 12, le).unwrap_or(0) as u64,
                p_filesz: r32(b, off + 16, le).unwrap_or(0) as u64,
                p_memsz: r32(b, off + 20, le).unwrap_or(0) as u64,
                p_flags: r32(b, off + 24, le).unwrap_or(0),
                p_align: r32(b, off + 28, le).unwrap_or(0) as u64,
            });
        }
    }
    out
}

fn parse_shdrs(b: &[u8], eh: &ElfHeader) -> Vec<Shdr> {
    let mut out = Vec::new();
    let entsz = eh.e_shentsize as usize;
    let need = if eh.class64 { 64 } else { 40 };
    if eh.e_shoff == 0 || entsz < need {
        return out;
    }
    for i in 0..eh.e_shnum as usize {
        let Some(off) = usize::try_from(eh.e_shoff)
            .ok()
            .and_then(|base| base.checked_add(i.checked_mul(entsz)?))
        else {
            break;
        };
        if off + need > b.len() {
            break;
        }
        let le = eh.little;
        if eh.class64 {
            out.push(Shdr {
                sh_name: r32(b, off, le).unwrap_or(0),
                sh_type: r32(b, off + 4, le).unwrap_or(0),
                sh_flags: r64(b, off + 8, le).unwrap_or(0),
                sh_addr: r64(b, off + 16, le).unwrap_or(0),
                sh_offset: r64(b, off + 24, le).unwrap_or(0),
                sh_size: r64(b, off + 32, le).unwrap_or(0),
                sh_link: r32(b, off + 40, le).unwrap_or(0),
                sh_info: r32(b, off + 44, le).unwrap_or(0),
                sh_addralign: r64(b, off + 48, le).unwrap_or(0),
                sh_entsize: r64(b, off + 56, le).unwrap_or(0),
            });
        } else {
            out.push(Shdr {
                sh_name: r32(b, off, le).unwrap_or(0),
                sh_type: r32(b, off + 4, le).unwrap_or(0),
                sh_flags: r32(b, off + 8, le).unwrap_or(0) as u64,
                sh_addr: r32(b, off + 12, le).unwrap_or(0) as u64,
                sh_offset: r32(b, off + 16, le).unwrap_or(0) as u64,
                sh_size: r32(b, off + 20, le).unwrap_or(0) as u64,
                sh_link: r32(b, off + 24, le).unwrap_or(0),
                sh_info: r32(b, off + 28, le).unwrap_or(0),
                sh_addralign: r32(b, off + 32, le).unwrap_or(0) as u64,
                sh_entsize: r32(b, off + 36, le).unwrap_or(0) as u64,
            });
        }
    }
    out
}

fn section_slice<'a>(b: &'a [u8], sh: &Shdr) -> &'a [u8] {
    if sh.sh_type == 8 {
        return &[];
    }
    let Ok(off) = usize::try_from(sh.sh_offset) else {
        return &[];
    };
    let Ok(sz) = usize::try_from(sh.sh_size) else {
        return &[];
    };
    let Some(end) = off.checked_add(sz) else {
        return &[];
    };
    b.get(off..end).unwrap_or(&[])
}

fn elf_type_name(t: u16) -> &'static str {
    match t {
        0 => "NONE (None)",
        1 => "REL (Relocatable file)",
        2 => "EXEC (Executable file)",
        3 => "DYN (Position-Independent Executable / Shared object)",
        4 => "CORE (Core file)",
        _ => "UNKNOWN",
    }
}

fn elf_machine_name(m: u16) -> &'static str {
    match m {
        3 => "Intel 80386",
        8 => "MIPS R3000",
        20 => "PowerPC",
        21 => "PowerPC64",
        40 => "ARM",
        62 => "Advanced Micro Devices X86-64",
        183 => "AArch64",
        243 => "RISC-V",
        _ => "Other",
    }
}

fn phdr_type_name(t: u32) -> &'static str {
    match t {
        0 => "NULL",
        1 => "LOAD",
        2 => "DYNAMIC",
        3 => "INTERP",
        4 => "NOTE",
        5 => "SHLIB",
        6 => "PHDR",
        7 => "TLS",
        0x6474_e550 => "GNU_EH_FRAME",
        0x6474_e551 => "GNU_STACK",
        0x6474_e552 => "GNU_RELRO",
        0x6474_e553 => "GNU_PROPERTY",
        _ => "UNKNOWN",
    }
}

fn shdr_type_name(t: u32) -> &'static str {
    match t {
        0 => "NULL",
        1 => "PROGBITS",
        2 => "SYMTAB",
        3 => "STRTAB",
        4 => "RELA",
        5 => "HASH",
        6 => "DYNAMIC",
        7 => "NOTE",
        8 => "NOBITS",
        9 => "REL",
        11 => "DYNSYM",
        14 => "INIT_ARRAY",
        15 => "FINI_ARRAY",
        17 => "GROUP",
        18 => "SYMTAB_SHNDX",
        0x6fff_fff6 => "GNU_HASH",
        0x6fff_fffe => "VERNEED",
        0x6fff_ffff => "VERSYM",
        _ => "OTHER",
    }
}

fn dyn_tag_name(tag: i64) -> &'static str {
    match tag {
        0 => "NULL",
        1 => "NEEDED",
        2 => "PLTRELSZ",
        3 => "PLTGOT",
        4 => "HASH",
        5 => "STRTAB",
        6 => "SYMTAB",
        7 => "RELA",
        8 => "RELASZ",
        9 => "RELAENT",
        10 => "STRSZ",
        11 => "SYMENT",
        12 => "INIT",
        13 => "FINI",
        14 => "SONAME",
        15 => "RPATH",
        16 => "SYMBOLIC",
        17 => "REL",
        20 => "PLTREL",
        21 => "DEBUG",
        23 => "JMPREL",
        25 => "INIT_ARRAY",
        26 => "FINI_ARRAY",
        29 => "RUNPATH",
        30 => "FLAGS",
        0x6fff_fef5 => "GNU_HASH",
        0x6fff_fff9 => "RELACOUNT",
        _ => "UNKNOWN",
    }
}

fn vaddr_to_file_offset(phdrs: &[Phdr], va: u64) -> Option<usize> {
    for p in phdrs {
        if p.p_type == 1 && va >= p.p_vaddr && va < p.p_vaddr.saturating_add(p.p_filesz) {
            return usize::try_from(p.p_offset + (va - p.p_vaddr)).ok();
        }
    }
    None
}

fn find_section_idx(b: &[u8], shdrs: &[Shdr], shstr: &[u8], spec: &[u8]) -> Option<usize> {
    if let Ok(idx) = core::str::from_utf8(spec).unwrap_or("").parse::<usize>() {
        if idx < shdrs.len() {
            return Some(idx);
        }
    }
    let _ = b;
    for (idx, sh) in shdrs.iter().enumerate() {
        if cstr_at(shstr, sh.sh_name) == spec {
            return Some(idx);
        }
    }
    None
}

pub fn run_readelf(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut show_hdr = false;
    let mut show_ph = false;
    let mut show_sh = false;
    let mut show_syms = false;
    let mut show_dynsyms = false;
    let mut show_dyn = false;
    let mut show_rel = false;
    let mut show_notes = false;
    let mut show_groups = false;
    let mut hex_secs: Vec<Vec<u8>> = Vec::new();
    let mut str_secs: Vec<Vec<u8>> = Vec::new();
    let mut files: Vec<&[u8]> = Vec::new();

    let mut i = 0usize;
    let mut end_opts = false;
    while i < args.len() {
        let a = args[i];
        if end_opts || !a.starts_with(b"-") || a == b"-" {
            files.push(a);
            i += 1;
            continue;
        }
        if a == b"--" {
            end_opts = true;
            i += 1;
            continue;
        }
        if a.starts_with(b"--") {
            let (name, val) = match a.iter().position(|&b| b == b'=') {
                Some(eq) => (&a[..eq], Some(&a[eq + 1..])),
                None => (a, None),
            };
            let take_sec = |idx: &mut usize| -> Option<Vec<u8>> {
                if let Some(v) = val {
                    Some(v.to_vec())
                } else if *idx + 1 < args.len() {
                    *idx += 1;
                    Some(args[*idx].to_vec())
                } else {
                    None
                }
            };
            match name {
                b"--help" => return write_stdout_checked(sys, program_name, READELF_HELP, 1).err().unwrap_or(0),
                b"--version" => return write_stdout_checked(sys, program_name, READELF_VERSION, 1).err().unwrap_or(0),
                b"--all" => {
                    show_hdr = true;
                    show_ph = true;
                    show_sh = true;
                    show_syms = true;
                    show_rel = true;
                    show_dyn = true;
                    show_notes = true;
                    show_groups = true;
                }
                b"--file-header" => show_hdr = true,
                b"--program-headers" | b"--segments" => show_ph = true,
                b"--section-headers" | b"--sections" => show_sh = true,
                b"--headers" => {
                    show_hdr = true;
                    show_ph = true;
                    show_sh = true;
                }
                b"--syms" | b"--symbols" => show_syms = true,
                b"--dyn-syms" => show_dynsyms = true,
                b"--dynamic" => show_dyn = true,
                b"--relocs" => show_rel = true,
                b"--notes" => show_notes = true,
                b"--section-groups" => show_groups = true,
                b"--wide" | b"--arch-specific" | b"--decompress" => {}
                b"--hex-dump" => {
                    let Some(s) = take_sec(&mut i) else { return 1 };
                    hex_secs.push(s);
                }
                b"--string-dump" => {
                    let Some(s) = take_sec(&mut i) else { return 1 };
                    str_secs.push(s);
                }
                _ => {
                    emit_stderr(sys, &format_error(program_name, None, a));
                    return 1;
                }
            }
            i += 1;
            continue;
        }

        let mut j = 1usize;
        while j < a.len() {
            match a[j] {
                b'H' => return write_stdout_checked(sys, program_name, READELF_HELP, 1).err().unwrap_or(0),
                b'v' => return write_stdout_checked(sys, program_name, READELF_VERSION, 1).err().unwrap_or(0),
                b'a' => {
                    show_hdr = true;
                    show_ph = true;
                    show_sh = true;
                    show_syms = true;
                    show_rel = true;
                    show_dyn = true;
                    show_notes = true;
                    show_groups = true;
                }
                b'h' => show_hdr = true,
                b'l' => show_ph = true,
                b'S' => show_sh = true,
                b'e' => {
                    show_hdr = true;
                    show_ph = true;
                    show_sh = true;
                }
                b's' => show_syms = true,
                b'd' => show_dyn = true,
                b'r' => show_rel = true,
                b'n' => show_notes = true,
                b'g' => show_groups = true,
                b'W' | b'A' | b'z' => {}
                b'x' | b'p' => {
                    let opt = a[j];
                    let v = if j + 1 < a.len() {
                        let r = a[j + 1..].to_vec();
                        j = a.len();
                        r
                    } else if i + 1 < args.len() {
                        i += 1;
                        j = a.len();
                        args[i].to_vec()
                    } else {
                        return 1;
                    };
                    if opt == b'x' {
                        hex_secs.push(v);
                    } else {
                        str_secs.push(v);
                    }
                    continue;
                }
                _ => {
                    emit_stderr(sys, &format_error(program_name, None, a));
                    return 1;
                }
            }
            j += 1;
        }
        i += 1;
    }

    if files.is_empty() {
        emit_stderr(sys, &format_error(program_name, None, b"Nothing to do."));
        return 1;
    }

    let nothing_selected = !show_hdr
        && !show_ph
        && !show_sh
        && !show_syms
        && !show_dynsyms
        && !show_dyn
        && !show_rel
        && !show_notes
        && !show_groups
        && hex_secs.is_empty()
        && str_secs.is_empty();
    if nothing_selected {
        show_hdr = true;
    }

    let mut rc = 0i32;
    let multi = files.len() > 1;
    for path in files {
        let bytes = match sys.read_file(path) {
            Ok(b) => b,
            Err(e) => {
                emit_stderr(sys, &format_error(program_name, Some(e), path));
                rc = 1;
                continue;
            }
        };
        let eh = match parse_elf_header(&bytes) {
            Ok(h) => h,
            Err(msg) => {
                emit_stderr(sys, &format_error(program_name, None, msg.as_bytes()));
                rc = 1;
                continue;
            }
        };
        let phdrs = parse_phdrs(&bytes, &eh);
        let shdrs = parse_shdrs(&bytes, &eh);
        let shstr = shdrs
            .get(eh.e_shstrndx as usize)
            .map(|sh| section_slice(&bytes, sh))
            .unwrap_or(&[]);

        let mut out = String::new();
        if multi {
            out.push_str(&format!("\nFile: {}\n", String::from_utf8_lossy(path)));
        }

        if show_hdr {
            out.push_str("ELF Header:\n  Magic:   ");
            for b in &bytes[..16] {
                out.push_str(&format!("{b:02x} "));
            }
            out.push('\n');
            out.push_str(&format!(
                "  Class:                             {}\n",
                if eh.class64 { "ELF64" } else { "ELF32" }
            ));
            out.push_str(&format!(
                "  Data:                              {}\n",
                if eh.little {
                    "2's complement, little endian"
                } else {
                    "2's complement, big endian"
                }
            ));
            out.push_str(&format!("  Version:                           {} (current)\n", eh.e_version));
            out.push_str(&format!("  OS/ABI:                            {}\n", eh.osabi));
            out.push_str(&format!("  ABI Version:                       {}\n", eh.abiver));
            out.push_str(&format!("  Type:                              {}\n", elf_type_name(eh.e_type)));
            out.push_str(&format!("  Machine:                           {}\n", elf_machine_name(eh.e_machine)));
            out.push_str(&format!("  Entry point address:               0x{:x}\n", eh.e_entry));
            out.push_str(&format!("  Start of program headers:          {} (bytes into file)\n", eh.e_phoff));
            out.push_str(&format!("  Start of section headers:          {} (bytes into file)\n", eh.e_shoff));
            out.push_str(&format!("  Flags:                             0x{:x}\n", eh.e_flags));
            out.push_str(&format!("  Size of this header:               {} (bytes)\n", eh.e_ehsize));
            out.push_str(&format!("  Size of program headers:           {} (bytes)\n", eh.e_phentsize));
            out.push_str(&format!("  Number of program headers:         {}\n", eh.e_phnum));
            out.push_str(&format!("  Size of section headers:           {} (bytes)\n", eh.e_shentsize));
            out.push_str(&format!("  Number of section headers:         {}\n", eh.e_shnum));
            out.push_str(&format!("  Section header string table index: {}\n", eh.e_shstrndx));
        }

        if show_ph {
            if phdrs.is_empty() {
                out.push_str("\nThere are no program headers in this file.\n");
            } else {
                out.push_str(&format!(
                    "\nElf file type is {}\nEntry point 0x{:x}\nThere are {} program headers, starting at offset {}\n\nProgram Headers:\n  Type           Offset             VirtAddr           PhysAddr           FileSiz            MemSiz              Flags  Align\n",
                    elf_type_name(eh.e_type),
                    eh.e_entry,
                    phdrs.len(),
                    eh.e_phoff
                ));
                for p in &phdrs {
                    let mut fl = [b' '; 3];
                    if (p.p_flags & 4) != 0 {
                        fl[0] = b'R';
                    }
                    if (p.p_flags & 2) != 0 {
                        fl[1] = b'W';
                    }
                    if (p.p_flags & 1) != 0 {
                        fl[2] = b'E';
                    }
                    out.push_str(&format!(
                        "  {:<14} 0x{:016x} 0x{:016x} 0x{:016x} 0x{:016x} 0x{:016x}  {}  0x{:x}\n",
                        phdr_type_name(p.p_type),
                        p.p_offset,
                        p.p_vaddr,
                        p.p_paddr,
                        p.p_filesz,
                        p.p_memsz,
                        String::from_utf8_lossy(&fl),
                        p.p_align
                    ));
                }
            }
        }

        if show_sh {
            if shdrs.is_empty() {
                out.push_str("\nThere are no sections in this file.\n");
            } else {
                out.push_str(&format!(
                    "\nThere are {} section headers, starting at offset 0x{:x}:\n\nSection Headers:\n  [Nr] Name              Type            Address          Off    Size   ES Flg Lk Inf Al\n",
                    shdrs.len(),
                    eh.e_shoff
                ));
                for (idx, sh) in shdrs.iter().enumerate() {
                    let name = String::from_utf8_lossy(cstr_at(shstr, sh.sh_name));
                    out.push_str(&format!(
                        "  [{idx:2}] {name:<17} {:<15} {:016x} {:06x} {:06x} {:02x} {:3x} {:2} {:3} {:2}\n",
                        shdr_type_name(sh.sh_type),
                        sh.sh_addr,
                        sh.sh_offset,
                        sh.sh_size,
                        sh.sh_entsize,
                        sh.sh_flags,
                        sh.sh_link,
                        sh.sh_info,
                        sh.sh_addralign
                    ));
                }
            }
        }

        if show_dyn {
            let mut dyn_entries: Vec<(i64, u64)> = Vec::new();
            let mut strtab_slice: &[u8] = &[];
            if let Some(dyn_sh) = shdrs.iter().find(|s| s.sh_type == 6) {
                let dbytes = section_slice(&bytes, dyn_sh);
                strtab_slice = shdrs
                    .get(dyn_sh.sh_link as usize)
                    .map(|s| section_slice(&bytes, s))
                    .unwrap_or(&[]);
                let esz = if eh.class64 { 16 } else { 8 };
                let mut off = 0usize;
                while off + esz <= dbytes.len() {
                    let (tag, val) = if eh.class64 {
                        (
                            r64(dbytes, off, eh.little).unwrap_or(0) as i64,
                            r64(dbytes, off + 8, eh.little).unwrap_or(0),
                        )
                    } else {
                        (
                            r32(dbytes, off, eh.little).unwrap_or(0) as i32 as i64,
                            r32(dbytes, off + 4, eh.little).unwrap_or(0) as u64,
                        )
                    };
                    dyn_entries.push((tag, val));
                    off += esz;
                    if tag == 0 {
                        break;
                    }
                }
            } else if let Some(dyn_ph) = phdrs.iter().find(|p| p.p_type == 2) {
                if let (Ok(off), Ok(sz)) = (usize::try_from(dyn_ph.p_offset), usize::try_from(dyn_ph.p_filesz)) {
                    if let Some(dbytes) = bytes.get(off..off.saturating_add(sz)) {
                        let esz = if eh.class64 { 16 } else { 8 };
                        let mut p = 0usize;
                        let mut str_va = None;
                        while p + esz <= dbytes.len() {
                            let (tag, val) = if eh.class64 {
                                (
                                    r64(dbytes, p, eh.little).unwrap_or(0) as i64,
                                    r64(dbytes, p + 8, eh.little).unwrap_or(0),
                                )
                            } else {
                                (
                                    r32(dbytes, p, eh.little).unwrap_or(0) as i32 as i64,
                                    r32(dbytes, p + 4, eh.little).unwrap_or(0) as u64,
                                )
                            };
                            if tag == 5 {
                                str_va = Some(val);
                            }
                            dyn_entries.push((tag, val));
                            p += esz;
                            if tag == 0 {
                                break;
                            }
                        }
                        if let Some(va) = str_va {
                            if let Some(foff) = vaddr_to_file_offset(&phdrs, va) {
                                strtab_slice = &bytes[foff..];
                            }
                        }
                    }
                }
            }

            if dyn_entries.is_empty() {
                out.push_str("\nThere is no dynamic section in this file.\n");
            } else {
                out.push_str(&format!("\nDynamic section contains {} entries:\n  Tag        Type                         Name/Value\n", dyn_entries.len()));
                for (tag, val) in dyn_entries {
                    let tname = dyn_tag_name(tag);
                    if matches!(tag, 1 | 14 | 15 | 29) && !strtab_slice.is_empty() {
                        let s = String::from_utf8_lossy(cstr_at(strtab_slice, val as u32));
                        let label = if tag == 1 {
                            "Shared library"
                        } else if tag == 14 {
                            "Library soname"
                        } else {
                            "Library path"
                        };
                        out.push_str(&format!(" 0x{tag:016x} ({tname})           {label}: [{s}]\n"));
                    } else {
                        out.push_str(&format!(" 0x{tag:016x} ({tname})           0x{val:x}\n"));
                    }
                }
            }
        }

        if show_syms || show_dynsyms {
            let mut printed_any = false;
            for sh in &shdrs {
                let want = (show_syms && (sh.sh_type == 2 || sh.sh_type == 11))
                    || (show_dynsyms && sh.sh_type == 11);
                if !want {
                    continue;
                }
                printed_any = true;
                let sbytes = section_slice(&bytes, sh);
                let strtab = shdrs
                    .get(sh.sh_link as usize)
                    .map(|s| section_slice(&bytes, s))
                    .unwrap_or(&[]);
                let esz = if eh.class64 { 24 } else { 16 };
                let cnt = sbytes.len() / esz;
                let sname = String::from_utf8_lossy(cstr_at(shstr, sh.sh_name));
                out.push_str(&format!("\nSymbol table '{sname}' contains {cnt} entries:\n   Num:    Value          Size Type    Bind   Vis      Ndx Name\n"));
                for idx in 0..cnt {
                    let base = idx * esz;
                    let (st_name, st_info, st_other, st_shndx, st_val, st_size) = if eh.class64 {
                        (
                            r32(sbytes, base, eh.little).unwrap_or(0),
                            sbytes[base + 4],
                            sbytes[base + 5],
                            r16(sbytes, base + 6, eh.little).unwrap_or(0),
                            r64(sbytes, base + 8, eh.little).unwrap_or(0),
                            r64(sbytes, base + 16, eh.little).unwrap_or(0),
                        )
                    } else {
                        (
                            r32(sbytes, base, eh.little).unwrap_or(0),
                            sbytes[base + 12],
                            sbytes[base + 13],
                            r16(sbytes, base + 14, eh.little).unwrap_or(0),
                            r32(sbytes, base + 4, eh.little).unwrap_or(0) as u64,
                            r32(sbytes, base + 8, eh.little).unwrap_or(0) as u64,
                        )
                    };
                    let _ = st_other;
                    let bind = match st_info >> 4 {
                        0 => "LOCAL",
                        1 => "GLOBAL",
                        2 => "WEAK",
                        _ => "OTHER",
                    };
                    let stype = match st_info & 0xf {
                        0 => "NOTYPE",
                        1 => "OBJECT",
                        2 => "FUNC",
                        3 => "SECTION",
                        4 => "FILE",
                        _ => "OTHER",
                    };
                    let sym_name = String::from_utf8_lossy(cstr_at(strtab, st_name));
                    out.push_str(&format!(
                        "  {idx:4}: {st_val:016x} {st_size:5} {stype:<7} {bind:<6} DEFAULT {st_shndx:3} {sym_name}\n"
                    ));
                }
            }
            if !printed_any {
                out.push_str("\nThere is no symbol table in this file.\n");
            }
        }

        if show_notes {
            let mut note_count = 0usize;
            for sh in shdrs.iter().filter(|s| s.sh_type == 7) {
                let nbytes = section_slice(&bytes, sh);
                let mut np = 0usize;
                while np + 12 <= nbytes.len() {
                    let nsz = r32(nbytes, np, eh.little).unwrap_or(0) as usize;
                    let dsz = r32(nbytes, np + 4, eh.little).unwrap_or(0) as usize;
                    let ntype = r32(nbytes, np + 8, eh.little).unwrap_or(0);
                    let name_start = np + 12;
                    let name_end = name_start + nsz.div_ceil(4) * 4;
                    let desc_end = name_end + dsz.div_ceil(4) * 4;
                    if desc_end > nbytes.len() {
                        break;
                    }
                    let owner = cstr_at(&nbytes[name_start..name_start + nsz], 0);
                    let sname = String::from_utf8_lossy(cstr_at(shstr, sh.sh_name));
                    out.push_str(&format!(
                        "\nDisplaying notes found in: {sname}\n  Owner                Data size \tDescription\n  {:<20} 0x{dsz:08x}\t0x{ntype:x}\n",
                        String::from_utf8_lossy(owner)
                    ));
                    if owner == b"GNU" && ntype == 3 {
                        let desc = &nbytes[name_end..name_end + dsz];
                        out.push_str("    Build ID: ");
                        for b in desc {
                            out.push_str(&format!("{b:02x}"));
                        }
                        out.push('\n');
                    }
                    note_count += 1;
                    np = desc_end;
                }
            }
            if note_count == 0 {
                for p in phdrs.iter().filter(|p| p.p_type == 4) {
                    if let (Ok(off), Ok(sz)) = (usize::try_from(p.p_offset), usize::try_from(p.p_filesz)) {
                        if let Some(nbytes) = bytes.get(off..off.saturating_add(sz)) {
                            let mut np = 0usize;
                            while np + 12 <= nbytes.len() {
                                let nsz = r32(nbytes, np, eh.little).unwrap_or(0) as usize;
                                let dsz = r32(nbytes, np + 4, eh.little).unwrap_or(0) as usize;
                                let ntype = r32(nbytes, np + 8, eh.little).unwrap_or(0);
                                let name_start = np + 12;
                                let name_end = name_start + nsz.div_ceil(4) * 4;
                                let desc_end = name_end + dsz.div_ceil(4) * 4;
                                if desc_end > nbytes.len() {
                                    break;
                                }
                                let owner = cstr_at(&nbytes[name_start..name_start + nsz], 0);
                                out.push_str(&format!(
                                    "\n  {:<20} 0x{dsz:08x}\t0x{ntype:x}\n",
                                    String::from_utf8_lossy(owner)
                                ));
                                note_count += 1;
                                np = desc_end;
                            }
                        }
                    }
                }
            }
            let _ = note_count;
        }

        if show_rel {
            let mut rel_any = false;
            for sh in shdrs.iter().filter(|s| s.sh_type == 4 || s.sh_type == 9) {
                rel_any = true;
                let rbytes = section_slice(&bytes, sh);
                let esz = if sh.sh_type == 4 {
                    if eh.class64 { 24 } else { 12 }
                } else if eh.class64 {
                    16
                } else {
                    8
                };
                let cnt = rbytes.len() / esz;
                let sname = String::from_utf8_lossy(cstr_at(shstr, sh.sh_name));
                out.push_str(&format!("\nRelocation section '{sname}' at offset 0x{:x} contains {cnt} entries:\n", sh.sh_offset));
                for idx in 0..cnt {
                    let base = idx * esz;
                    let (roff, rinfo) = if eh.class64 {
                        (
                            r64(rbytes, base, eh.little).unwrap_or(0),
                            r64(rbytes, base + 8, eh.little).unwrap_or(0),
                        )
                    } else {
                        (
                            r32(rbytes, base, eh.little).unwrap_or(0) as u64,
                            r32(rbytes, base + 4, eh.little).unwrap_or(0) as u64,
                        )
                    };
                    out.push_str(&format!("  {roff:012x}  {rinfo:012x}\n"));
                }
            }
            if !rel_any {
                out.push_str("\nThere are no relocations in this file.\n");
            }
        }

        if show_groups && !shdrs.iter().any(|s| s.sh_type == 17) {
            out.push_str("\nThere are no section groups in this file.\n");
        }

        for spec in &hex_secs {
            let Some(idx) = find_section_idx(&bytes, &shdrs, shstr, spec) else {
                emit_stderr(sys, &format_error(program_name, None, b"section not found"));
                rc = 1;
                continue;
            };
            let sbytes = section_slice(&bytes, &shdrs[idx]);
            out.push_str(&format!(
                "\nHex dump of section '{}':\n",
                String::from_utf8_lossy(cstr_at(shstr, shdrs[idx].sh_name))
            ));
            for (row, chunk) in sbytes.chunks(16).enumerate() {
                out.push_str(&format!("  0x{:08x} ", row * 16));
                for (bi, &b) in chunk.iter().enumerate() {
                    out.push_str(&format!("{b:02x}"));
                    if bi % 4 == 3 {
                        out.push(' ');
                    }
                }
                for bi in chunk.len()..16 {
                    out.push_str("  ");
                    if bi % 4 == 3 {
                        out.push(' ');
                    }
                }
                for &b in chunk {
                    out.push(if (0x20..0x7f).contains(&b) { b as char } else { '.' });
                }
                out.push('\n');
            }
        }

        for spec in &str_secs {
            let Some(idx) = find_section_idx(&bytes, &shdrs, shstr, spec) else {
                emit_stderr(sys, &format_error(program_name, None, b"section not found"));
                rc = 1;
                continue;
            };
            let sbytes = section_slice(&bytes, &shdrs[idx]);
            out.push_str(&format!(
                "\nString dump of section '{}':\n",
                String::from_utf8_lossy(cstr_at(shstr, shdrs[idx].sh_name))
            ));
            let mut p = 0usize;
            while p < sbytes.len() {
                if sbytes[p] == 0 {
                    p += 1;
                    continue;
                }
                let end = sbytes[p..]
                    .iter()
                    .position(|&b| b == 0)
                    .map(|k| p + k)
                    .unwrap_or(sbytes.len());
                out.push_str(&format!("  [{p:6x}]  {}\n", String::from_utf8_lossy(&sbytes[p..end])));
                p = end + 1;
            }
        }

        if let Err(wrc) = write_stdout_checked(sys, program_name, out.as_bytes(), 1) {
            return wrc;
        }
    }
    rc
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use rustbox_sys::mock::MockSys;

    #[test]
    fn readelf_parses_minimal_elf64_and_rejects_garbage() {
        let mut elf = vec![0u8; 64];
        elf[..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2; // ELF64
        elf[5] = 1; // LE
        elf[6] = 1;
        elf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        elf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        elf[24..32].copy_from_slice(&0x401000u64.to_le_bytes());
        elf[52..54].copy_from_slice(&64u16.to_le_bytes());

        let mut sys = MockSys::default();
        sys.files.insert(b"mini.elf".to_vec(), elf);
        sys.files.insert(b"bad.elf".to_vec(), b"not-elf".to_vec());

        assert_eq!(run_readelf(b"readelf", &[b"-h", b"mini.elf"], &mut sys), 0);
        let text = String::from_utf8_lossy(&sys.stdout);
        assert!(text.contains("ELF64"));
        assert!(text.contains("X86-64"));
        assert!(text.contains("0x401000"));

        assert_eq!(run_readelf(b"readelf", &[b"-h", b"bad.elf"], &mut sys), 1);
    }
}
