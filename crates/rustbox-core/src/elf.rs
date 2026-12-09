// SPDX-License-Identifier: GPL-3.0-or-later

//! Shared `#![no_std]` ELF32/ELF64 (little- and big-endian) zero-copy header,
//! program-header, section-header, and string-table inspector.

use alloc::vec::Vec;

use crate::byte_io::{Endian, cstr_at, get_u16, get_u32, get_u64};

pub const ELF_MAGIC: &[u8; 4] = b"\x7fELF";
pub const SHT_NOBITS: u32 = 8;
pub const SHN_XINDEX_U16: u16 = 0xffff;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ElfClass {
    Elf32,
    Elf64,
}

impl ElfClass {
    #[inline]
    pub const fn is_64(self) -> bool {
        matches!(self, Self::Elf64)
    }
}

pub fn symbol_type_name(kind: u8, gnu_ifunc: bool) -> Option<&'static str> {
    Some(match kind {
        0 => "NOTYPE",
        1 => "OBJECT",
        2 => "FUNC",
        3 => "SECTION",
        4 => "FILE",
        5 => "COMMON",
        6 => "TLS",
        10 if gnu_ifunc => "IFUNC",
        _ => return None,
    })
}

/// Base-relative relocations in the x86-64 and AArch64 ABIs, including ILP32.
pub fn relative_relocation_name(machine: u16, class: ElfClass, info: u64) -> Option<&'static str> {
    let kind = if class.is_64() { info as u32 } else { u32::from(info as u8) };
    Some(match (machine, class, kind) {
        (62, _, 8) => "R_X86_64_RELATIVE",
        (62, _, 37) => "R_X86_64_IRELATIVE",
        (62, _, 38) => "R_X86_64_RELATIVE64",
        (183, ElfClass::Elf64, 1027) => "R_AARCH64_RELATIVE",
        (183, ElfClass::Elf64, 1032) => "R_AARCH64_IRELATIVE",
        (183, ElfClass::Elf32, 183) => "R_AARCH64_P32_RELATIVE",
        (183, ElfClass::Elf32, 188) => "R_AARCH64_P32_IRELATIVE",
        _ => return None,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ElfHeader {
    pub class: ElfClass,
    pub endian: Endian,
    pub osabi: u8,
    pub abiver: u8,
    pub e_type: u16,
    pub e_machine: u16,
    pub e_version: u32,
    pub e_entry: u64,
    pub e_phoff: u64,
    pub e_shoff: u64,
    pub e_flags: u32,
    pub e_ehsize: u16,
    pub e_phentsize: u16,
    pub e_phnum: u16,
    pub e_shentsize: u16,
    pub e_shnum_raw: u16,
    pub e_shstrndx_raw: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ElfPhdr {
    pub p_type: u32,
    pub p_flags: u32,
    pub p_offset: u64,
    pub p_vaddr: u64,
    pub p_paddr: u64,
    pub p_filesz: u64,
    pub p_memsz: u64,
    pub p_align: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ElfShdr {
    pub sh_name: u32,
    pub sh_type: u32,
    pub sh_flags: u64,
    pub sh_addr: u64,
    pub sh_offset: u64,
    pub sh_size: u64,
    pub sh_link: u32,
    pub sh_info: u32,
    pub sh_addralign: u64,
    pub sh_entsize: u64,
    pub name: Vec<u8>,
}

#[inline]
pub fn is_elf_magic(data: &[u8]) -> bool {
    data.get(0..4) == Some(ELF_MAGIC.as_slice())
}

pub fn parse_elf_header(b: &[u8]) -> Result<ElfHeader, &'static str> {
    if b.len() < 52 || !is_elf_magic(b) {
        return Err("Not an ELF file - it has the wrong magic bytes at the start");
    }
    let class = match b[4] {
        1 => ElfClass::Elf32,
        2 => ElfClass::Elf64,
        _ => return Err("Invalid ELF class"),
    };
    let endian = match b[5] {
        1 => Endian::Little,
        2 => Endian::Big,
        _ => return Err("Invalid ELF data encoding"),
    };
    if class.is_64() && b.len() < 64 {
        return Err("Truncated ELF64 header");
    }
    let e_type = get_u16(b, 16, endian).ok_or("bad header")?;
    let e_machine = get_u16(b, 18, endian).ok_or("bad header")?;
    let e_version = get_u32(b, 20, endian).ok_or("bad header")?;
    if class.is_64() {
        Ok(ElfHeader {
            class,
            endian,
            osabi: b[7],
            abiver: b[8],
            e_type,
            e_machine,
            e_version,
            e_entry: get_u64(b, 24, endian).ok_or("bad header")?,
            e_phoff: get_u64(b, 32, endian).ok_or("bad header")?,
            e_shoff: get_u64(b, 40, endian).ok_or("bad header")?,
            e_flags: get_u32(b, 48, endian).ok_or("bad header")?,
            e_ehsize: get_u16(b, 52, endian).ok_or("bad header")?,
            e_phentsize: get_u16(b, 54, endian).ok_or("bad header")?,
            e_phnum: get_u16(b, 56, endian).ok_or("bad header")?,
            e_shentsize: get_u16(b, 58, endian).ok_or("bad header")?,
            e_shnum_raw: get_u16(b, 60, endian).ok_or("bad header")?,
            e_shstrndx_raw: get_u16(b, 62, endian).ok_or("bad header")?,
        })
    } else {
        Ok(ElfHeader {
            class,
            endian,
            osabi: b[7],
            abiver: b[8],
            e_type,
            e_machine,
            e_version,
            e_entry: u64::from(get_u32(b, 24, endian).ok_or("bad header")?),
            e_phoff: u64::from(get_u32(b, 28, endian).ok_or("bad header")?),
            e_shoff: u64::from(get_u32(b, 32, endian).ok_or("bad header")?),
            e_flags: get_u32(b, 36, endian).ok_or("bad header")?,
            e_ehsize: get_u16(b, 40, endian).ok_or("bad header")?,
            e_phentsize: get_u16(b, 42, endian).ok_or("bad header")?,
            e_phnum: get_u16(b, 44, endian).ok_or("bad header")?,
            e_shentsize: get_u16(b, 46, endian).ok_or("bad header")?,
            e_shnum_raw: get_u16(b, 48, endian).ok_or("bad header")?,
            e_shstrndx_raw: get_u16(b, 50, endian).ok_or("bad header")?,
        })
    }
}

pub fn parse_elf_phdr_at(b: &[u8], off: usize, class: ElfClass, endian: Endian) -> Option<ElfPhdr> {
    if class.is_64() {
        if off.checked_add(56)? > b.len() {
            return None;
        }
        Some(ElfPhdr {
            p_type: get_u32(b, off, endian)?,
            p_flags: get_u32(b, off + 4, endian)?,
            p_offset: get_u64(b, off + 8, endian)?,
            p_vaddr: get_u64(b, off + 16, endian)?,
            p_paddr: get_u64(b, off + 24, endian)?,
            p_filesz: get_u64(b, off + 32, endian)?,
            p_memsz: get_u64(b, off + 40, endian)?,
            p_align: get_u64(b, off + 48, endian)?,
        })
    } else {
        if off.checked_add(32)? > b.len() {
            return None;
        }
        Some(ElfPhdr {
            p_type: get_u32(b, off, endian)?,
            p_offset: u64::from(get_u32(b, off + 4, endian)?),
            p_vaddr: u64::from(get_u32(b, off + 8, endian)?),
            p_paddr: u64::from(get_u32(b, off + 12, endian)?),
            p_filesz: u64::from(get_u32(b, off + 16, endian)?),
            p_memsz: u64::from(get_u32(b, off + 20, endian)?),
            p_flags: get_u32(b, off + 24, endian)?,
            p_align: u64::from(get_u32(b, off + 28, endian)?),
        })
    }
}

pub fn parse_elf_shdr_at(b: &[u8], off: usize, class: ElfClass, endian: Endian) -> Option<ElfShdr> {
    if class.is_64() {
        if off.checked_add(64)? > b.len() {
            return None;
        }
        Some(ElfShdr {
            sh_name: get_u32(b, off, endian)?,
            sh_type: get_u32(b, off + 4, endian)?,
            sh_flags: get_u64(b, off + 8, endian)?,
            sh_addr: get_u64(b, off + 16, endian)?,
            sh_offset: get_u64(b, off + 24, endian)?,
            sh_size: get_u64(b, off + 32, endian)?,
            sh_link: get_u32(b, off + 40, endian)?,
            sh_info: get_u32(b, off + 44, endian)?,
            sh_addralign: get_u64(b, off + 48, endian)?,
            sh_entsize: get_u64(b, off + 56, endian)?,
            name: Vec::new(),
        })
    } else {
        if off.checked_add(40)? > b.len() {
            return None;
        }
        Some(ElfShdr {
            sh_name: get_u32(b, off, endian)?,
            sh_type: get_u32(b, off + 4, endian)?,
            sh_flags: u64::from(get_u32(b, off + 8, endian)?),
            sh_addr: u64::from(get_u32(b, off + 12, endian)?),
            sh_offset: u64::from(get_u32(b, off + 16, endian)?),
            sh_size: u64::from(get_u32(b, off + 20, endian)?),
            sh_link: get_u32(b, off + 24, endian)?,
            sh_info: get_u32(b, off + 28, endian)?,
            sh_addralign: u64::from(get_u32(b, off + 32, endian)?),
            sh_entsize: u64::from(get_u32(b, off + 36, endian)?),
            name: Vec::new(),
        })
    }
}

/// Parse program headers. When `strict == true`, rejects truncated tables with `None`;
/// when `strict == false` (`readelf` diagnostic mode), returns all in-bounds entries.
pub fn parse_elf_phdrs(b: &[u8], eh: &ElfHeader, strict: bool) -> Option<Vec<ElfPhdr>> {
    if eh.e_phnum == 0 || eh.e_phoff == 0 {
        return Some(Vec::new());
    }
    let entsz = usize::from(eh.e_phentsize);
    let need = if eh.class.is_64() { 56 } else { 32 };
    if entsz < need {
        return if strict { None } else { Some(Vec::new()) };
    }
    let phoff = match usize::try_from(eh.e_phoff) {
        Ok(v) => v,
        Err(_) => return if strict { None } else { Some(Vec::new()) },
    };
    let count = usize::from(eh.e_phnum);
    if strict {
        let total = entsz.checked_mul(count)?;
        if phoff.checked_add(total)? > b.len() {
            return None;
        }
    }
    let mut out = Vec::new();
    let _ = out.try_reserve(count.min(b.len() / need.max(1)));
    for i in 0..count {
        let Some(off) = i.checked_mul(entsz).and_then(|d| phoff.checked_add(d)) else {
            return if strict { None } else { Some(out) };
        };
        match parse_elf_sh_or_ph(b, off, need) {
            true => {
                if let Some(ph) = parse_elf_phdr_at(b, off, eh.class, eh.endian) {
                    out.push(ph);
                } else if strict {
                    return None;
                } else {
                    break;
                }
            }
            false => {
                if strict {
                    return None;
                }
                break;
            }
        }
    }
    Some(out)
}

#[inline]
fn parse_elf_sh_or_ph(b: &[u8], off: usize, need: usize) -> bool {
    off.checked_add(need).is_some_and(|end| end <= b.len())
}

/// Parse section headers (supporting ELF extended section numbering in `shdr[0]`) and
/// optionally populate `sh.name` from `.shstrtab`. Returns `(sections, resolved_shstrndx)`.
pub fn parse_elf_shdrs(b: &[u8], eh: &ElfHeader, strict: bool) -> Option<(Vec<ElfShdr>, usize)> {
    let mut shnum = usize::from(eh.e_shnum_raw);
    let mut shstrndx = usize::from(eh.e_shstrndx_raw);
    if eh.e_shoff == 0 {
        return Some((Vec::new(), shstrndx));
    }
    let entsz = usize::from(eh.e_shentsize);
    let need = if eh.class.is_64() { 64 } else { 40 };
    if entsz < need {
        return if strict { None } else { Some((Vec::new(), shstrndx)) };
    }
    let shoff = match usize::try_from(eh.e_shoff) {
        Ok(v) => v,
        Err(_) => return if strict { None } else { Some((Vec::new(), shstrndx)) },
    };
    if shnum == 0 || eh.e_shstrndx_raw == SHN_XINDEX_U16 {
        if let Some(sec0) = parse_elf_shdr_at(b, shoff, eh.class, eh.endian) {
            if shnum == 0 {
                shnum = usize::try_from(sec0.sh_size).ok()?;
            }
            if eh.e_shstrndx_raw == SHN_XINDEX_U16 {
                shstrndx = usize::try_from(sec0.sh_link).ok()?;
            }
        } else if strict {
            return None;
        } else {
            return Some((Vec::new(), shstrndx));
        }
    }
    if strict {
        let total = entsz.checked_mul(shnum)?;
        if shoff.checked_add(total)? > b.len() {
            return None;
        }
    }
    let mut sections = Vec::new();
    let _ = sections.try_reserve(shnum.min(b.len() / need.max(1)));
    for i in 0..shnum {
        let Some(off) = i.checked_mul(entsz).and_then(|d| shoff.checked_add(d)) else {
            return if strict { None } else { Some((sections, shstrndx)) };
        };
        if let Some(sh) = parse_elf_shdr_at(b, off, eh.class, eh.endian) {
            sections.push(sh);
        } else if strict {
            return None;
        } else {
            break;
        }
    }
    if let Some(strsec) = sections.get(shstrndx) {
        if strsec.sh_type != SHT_NOBITS {
            let range = usize::try_from(strsec.sh_offset)
                .ok()
                .zip(usize::try_from(strsec.sh_size).ok())
                .and_then(|(o, s)| o.checked_add(s).map(|end| o..end));
            if let Some(shstrtab) = range.and_then(|r| b.get(r)) {
                let max_name_bytes = b.len().saturating_mul(4).clamp(64 * 1024, 16 * 1024 * 1024);
                let mut total_name_bytes = 0usize;
                for sec in &mut sections {
                    let s = cstr_at(shstrtab, sec.sh_name as usize);
                    if s.len() > 65536 {
                        if strict {
                            return None;
                        }
                        break;
                    }
                    total_name_bytes = total_name_bytes.saturating_add(s.len());
                    if total_name_bytes > max_name_bytes {
                        if strict {
                            return None;
                        }
                        break;
                    }
                    sec.name = s.to_vec();
                }
            }
        }
    }
    Some((sections, shstrndx))
}

#[inline]
pub fn elf_section_bytes<'a>(data: &'a [u8], sec: &ElfShdr) -> Option<&'a [u8]> {
    if sec.sh_type == SHT_NOBITS {
        return Some(&[]);
    }
    let off = usize::try_from(sec.sh_offset).ok()?;
    let sz = usize::try_from(sec.sh_size).ok()?;
    data.get(off..off.checked_add(sz)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relative_relocation_types_ignore_only_the_symbol_index() {
        use ElfClass::{Elf32, Elf64};
        for (machine, class, info, name) in [
            (62, Elf64, 0xffff_ffff_0000_0025, "R_X86_64_IRELATIVE"),
            (62, Elf32, 0xffff_ff25, "R_X86_64_IRELATIVE"),
            (183, Elf64, 0xffff_ffff_0000_0408, "R_AARCH64_IRELATIVE"),
            (183, Elf32, 0xffff_ffbc, "R_AARCH64_P32_IRELATIVE"),
        ] {
            assert_eq!(relative_relocation_name(machine, class, info), Some(name));
        }
        assert_eq!(relative_relocation_name(183, Elf64, 0xbc), None);
        assert_eq!(relative_relocation_name(62, Elf64, 0x125), None);
        assert_eq!(relative_relocation_name(3, Elf32, 37), None);
        assert_eq!(symbol_type_name(10, false), None);
    }

    #[test]
    fn parse_elf_shdrs_rejects_aliased_shstrtab_name_amplification() {
        // Build a compact ELF32 image with a 4096-byte .shstrtab name and 128 section headers
        // all pointing to sh_name = 1 (128 * 4096 = 512 KiB > max(64 KiB, 4 * ~9.3 KiB) = 64 KiB).
        let nsec: u16 = 130;
        let mut img = alloc::vec![0u8; 52];
        img[0..4].copy_from_slice(ELF_MAGIC);
        img[4] = 1; // ELFCLASS32
        img[5] = 1; // ELFDATA2LSB
        img[6] = 1;
        img[16..18].copy_from_slice(&1u16.to_le_bytes());
        img[18..20].copy_from_slice(&3u16.to_le_bytes());
        img[20..24].copy_from_slice(&1u32.to_le_bytes());
        img[40..42].copy_from_slice(&52u16.to_le_bytes());
        img[46..48].copy_from_slice(&40u16.to_le_bytes());
        img[48..50].copy_from_slice(&nsec.to_le_bytes());
        img[50..52].copy_from_slice(&1u16.to_le_bytes()); // shstrndx = 1

        let str_off = img.len() as u32;
        img.push(0);
        img.extend(core::iter::repeat_n(b's', 4096));
        img.push(0);
        let str_sz = (img.len() as u32) - str_off;
        while img.len() % 4 != 0 {
            img.push(0);
        }
        let shoff = img.len() as u32;
        img[32..36].copy_from_slice(&shoff.to_le_bytes());

        // Section 0: SHT_NULL
        img.extend_from_slice(&[0u8; 40]);
        // Section 1: .shstrtab
        let mut sh1 = [0u8; 40];
        sh1[0..4].copy_from_slice(&1u32.to_le_bytes());
        sh1[4..8].copy_from_slice(&3u32.to_le_bytes()); // SHT_STRTAB
        sh1[16..20].copy_from_slice(&str_off.to_le_bytes());
        sh1[20..24].copy_from_slice(&str_sz.to_le_bytes());
        img.extend_from_slice(&sh1);
        // Sections 2..130: aliased sh_name = 1
        for _ in 2..nsec {
            let mut sh = [0u8; 40];
            sh[0..4].copy_from_slice(&1u32.to_le_bytes());
            sh[4..8].copy_from_slice(&1u32.to_le_bytes());
            img.extend_from_slice(&sh);
        }

        let eh = parse_elf_header(&img).expect("valid header");
        // Strict mode (`nm` / `strip`) fails closed with None; diagnostic mode (`readelf`) caps decoded names.
        assert!(parse_elf_shdrs(&img, &eh, true).is_none());
        let (diag_secs, _) = parse_elf_shdrs(&img, &eh, false).expect("non-strict returns bounded Vec");
        let total_decoded: usize = diag_secs.iter().map(|s| s.name.len()).sum();
        assert!(total_decoded <= 64 * 1024);
    }
}
