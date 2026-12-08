// SPDX-License-Identifier: GPL-3.0-or-later

//! POSIX.1-2024 binary and compiler utilities: `ar`, `nm`, `strings`, `strip`, and `c17`.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::diag::format_error;
use rustbox_core::utmp::{MONTH_ABBR, unix_to_ymd_hms_utc};
use rustbox_sys::Sys;

use crate::common::{emit_stderr, read_all_stdin, write_stdout_checked};

const ENOENT: i32 = 2;

const AR_MAGIC: &[u8; 8] = b"!<arch>\n";
const AR_THIN_MAGIC: &[u8; 8] = b"!<thin>\n";
const AR_FMAG: &[u8; 2] = b"`\n";
const AR_HDR_SIZE: usize = 60;

const ELF_MAGIC: &[u8; 4] = b"\x7fELF";
const ELFCLASS32: u8 = 1;
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const ELFDATA2MSB: u8 = 2;

const SHT_NULL: u32 = 0;
const SHT_SYMTAB: u32 = 2;
const SHT_STRTAB: u32 = 3;
const SHT_RELA: u32 = 4;
const SHT_NOBITS: u32 = 8;
const SHT_REL: u32 = 9;
const SHT_DYNSYM: u32 = 11;
const SHT_SYMTAB_SHNDX: u32 = 18;

const SHF_WRITE: u64 = 0x1;
const SHF_ALLOC: u64 = 0x2;
const SHF_EXECINSTR: u64 = 0x4;

const STB_LOCAL: u8 = 0;
const STB_GLOBAL: u8 = 1;
const STB_WEAK: u8 = 2;
const STB_GNU_UNIQUE: u8 = 10;

const STT_OBJECT: u8 = 1;
const STT_SECTION: u8 = 3;
const STT_FILE: u8 = 4;
const STT_GNU_IFUNC: u8 = 10;

const SHN_UNDEF: u32 = 0;
const SHN_ABS: u32 = 0xfff1;
const SHN_COMMON: u32 = 0xfff2;
const SHN_XINDEX: u32 = 0xffff;

// ============================================================================
// Shared formatting, I/O, and numeric helpers
// ============================================================================

fn emit_diag(sys: &mut dyn Sys, program_name: &[u8], errno: Option<i32>, msg: &[u8]) {
    let formatted = format_error(program_name, errno, msg);
    emit_stderr(sys, &formatted);
}

fn basename_bytes(path: &[u8]) -> &[u8] {
    let trimmed = trim_trailing_slashes(path);
    trimmed.rsplit(|&b| b == b'/').next().unwrap_or(trimmed)
}

fn trim_trailing_slashes(mut path: &[u8]) -> &[u8] {
    while path.len() > 1 && path.ends_with(b"/") {
        path = &path[..path.len() - 1];
    }
    path
}

fn trim_ascii_spaces_end(mut s: &[u8]) -> &[u8] {
    while let Some(&b) = s.last() {
        if b == b' ' {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

fn trim_ascii_ws(mut s: &[u8]) -> &[u8] {
    while let Some(&b) = s.first() {
        if b == b' ' || b == b'\t' || b == b'\r' || b == b'\n' {
            s = &s[1..];
        } else {
            break;
        }
    }
    while let Some(&b) = s.last() {
        if b == b' ' || b == b'\t' || b == b'\r' || b == b'\n' {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

fn parse_u64_ascii(s: &[u8]) -> Option<u64> {
    if s.is_empty() {
        return None;
    }
    let mut acc = 0u64;
    for &b in s {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add(u64::from(b - b'0'))?;
    }
    Some(acc)
}

fn parse_usize_ascii(s: &[u8]) -> Option<usize> {
    usize::try_from(parse_u64_ascii(s)?).ok()
}

fn parse_octal_u32(s: &[u8]) -> Option<u32> {
    if s.is_empty() {
        return None;
    }
    let mut acc = 0u32;
    for &b in s {
        if !(b'0'..=b'7').contains(&b) {
            return None;
        }
        acc = acc.checked_mul(8)?.checked_add(u32::from(b - b'0'))?;
    }
    Some(acc)
}

fn write_all_file_mode(
    sys: &mut dyn Sys,
    path: &[u8],
    data: &[u8],
    mode: u32,
    excl: bool,
) -> Result<(), i32> {
    let fd = match sys.open_create_at_nofollow(
        rustbox_sys::AT_FDCWD,
        path,
        mode & 0o0777,
        true,
        excl,
    ) {
        Ok(fd) => fd,
        Err(38) => {
            if sys.lstat_kind(path) == Ok(rustbox_sys::FileKind::Symlink) {
                return Err(40);
            }
            sys.open_create_mode(path, mode & 0o0777, true, excl)?
        }
        Err(e) => return Err(e),
    };
    let mut offset = 0usize;
    while offset < data.len() {
        let end = offset.saturating_add(65536).min(data.len());
        if let Err(e) = sys.write_fd(fd, &data[offset..end]) {
            let _ = sys.close_fd(fd);
            return Err(e);
        }
        offset = end;
    }
    sys.close_fd(fd)
}

fn push_u64_decimal(out: &mut Vec<u8>, mut val: u64) {
    if val == 0 {
        out.push(b'0');
        return;
    }
    let mut buf = [0u8; 20];
    let mut idx = buf.len();
    while val > 0 {
        idx -= 1;
        buf[idx] = b'0' + (val % 10) as u8;
        val /= 10;
    }
    out.extend_from_slice(&buf[idx..]);
}

fn push_u64_octal(out: &mut Vec<u8>, mut val: u64) {
    if val == 0 {
        out.push(b'0');
        return;
    }
    let mut buf = [0u8; 22];
    let mut idx = buf.len();
    while val > 0 {
        idx -= 1;
        buf[idx] = b'0' + (val & 7) as u8;
        val >>= 3;
    }
    out.extend_from_slice(&buf[idx..]);
}

fn push_u64_hex(out: &mut Vec<u8>, mut val: u64) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    if val == 0 {
        out.push(b'0');
        return;
    }
    let mut buf = [0u8; 16];
    let mut idx = buf.len();
    while val > 0 {
        idx -= 1;
        buf[idx] = HEX[(val & 0xf) as usize];
        val >>= 4;
    }
    out.extend_from_slice(&buf[idx..]);
}

fn push_u64_padded(out: &mut Vec<u8>, val: u64, radix: NumRadix, width: usize, pad: u8) {
    let mut tmp = Vec::with_capacity(24);
    match radix {
        NumRadix::Hex => push_u64_hex(&mut tmp, val),
        NumRadix::Oct => push_u64_octal(&mut tmp, val),
        NumRadix::Dec => push_u64_decimal(&mut tmp, val),
    }
    if tmp.len() < width {
        for _ in 0..(width - tmp.len()) {
            out.push(pad);
        }
    }
    out.extend_from_slice(&tmp);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NumRadix {
    Hex,
    Oct,
    Dec,
}

fn cstr_from_table(table: &[u8], offset: usize) -> &[u8] {
    let Some(tail) = table.get(offset..) else {
        return b"";
    };
    let end = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
    &tail[..end]
}

// ============================================================================
// Safe ELF32 / ELF64 parser & writer primitives
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ElfClass {
    Elf32,
    Elf64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ElfEndian {
    Little,
    Big,
}

#[derive(Clone, Debug)]
struct ElfHeader {
    class: ElfClass,
    endian: ElfEndian,
    e_phoff: u64,
    e_ehsize: u16,
    e_phentsize: u16,
    e_phnum: u16,
    e_shstrndx: usize,
}

#[derive(Clone, Debug)]
struct ElfSection {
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
    name: Vec<u8>,
}

#[derive(Clone, Debug)]
struct ElfProgHeader {
    p_offset: u64,
    p_filesz: u64,
}

#[derive(Clone, Debug)]
struct ElfSymbol {
    name: Vec<u8>,
    st_info: u8,
    st_shndx: u32,
    st_value: u64,
    st_size: u64,
}

#[derive(Clone, Debug)]
struct ElfObject {
    header: ElfHeader,
    prog_headers: Vec<ElfProgHeader>,
    sections: Vec<ElfSection>,
}

fn read_u16(data: &[u8], off: usize, endian: ElfEndian) -> Option<u16> {
    let b = data.get(off..off.checked_add(2)?)?;
    let arr = [b[0], b[1]];
    Some(match endian {
        ElfEndian::Little => u16::from_le_bytes(arr),
        ElfEndian::Big => u16::from_be_bytes(arr),
    })
}

fn read_u32(data: &[u8], off: usize, endian: ElfEndian) -> Option<u32> {
    let b = data.get(off..off.checked_add(4)?)?;
    let arr = [b[0], b[1], b[2], b[3]];
    Some(match endian {
        ElfEndian::Little => u32::from_le_bytes(arr),
        ElfEndian::Big => u32::from_be_bytes(arr),
    })
}

fn read_u64(data: &[u8], off: usize, endian: ElfEndian) -> Option<u64> {
    let b = data.get(off..off.checked_add(8)?)?;
    let arr = [b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]];
    Some(match endian {
        ElfEndian::Little => u64::from_le_bytes(arr),
        ElfEndian::Big => u64::from_be_bytes(arr),
    })
}

fn write_u16(buf: &mut [u8], off: usize, val: u16, endian: ElfEndian) -> Option<()> {
    let dst = buf.get_mut(off..off.checked_add(2)?)?;
    let bytes = match endian {
        ElfEndian::Little => val.to_le_bytes(),
        ElfEndian::Big => val.to_be_bytes(),
    };
    dst.copy_from_slice(&bytes);
    Some(())
}

fn write_u32(buf: &mut [u8], off: usize, val: u32, endian: ElfEndian) -> Option<()> {
    let dst = buf.get_mut(off..off.checked_add(4)?)?;
    let bytes = match endian {
        ElfEndian::Little => val.to_le_bytes(),
        ElfEndian::Big => val.to_be_bytes(),
    };
    dst.copy_from_slice(&bytes);
    Some(())
}

fn write_u64(buf: &mut [u8], off: usize, val: u64, endian: ElfEndian) -> Option<()> {
    let dst = buf.get_mut(off..off.checked_add(8)?)?;
    let bytes = match endian {
        ElfEndian::Little => val.to_le_bytes(),
        ElfEndian::Big => val.to_be_bytes(),
    };
    dst.copy_from_slice(&bytes);
    Some(())
}

fn is_elf_magic(data: &[u8]) -> bool {
    data.get(0..4) == Some(ELF_MAGIC.as_slice())
}

fn parse_elf_section_raw(
    data: &[u8],
    off: usize,
    class: ElfClass,
    endian: ElfEndian,
) -> Option<ElfSection> {
    match class {
        ElfClass::Elf32 => {
            if off.checked_add(40)? > data.len() {
                return None;
            }
            Some(ElfSection {
                sh_name: read_u32(data, off, endian)?,
                sh_type: read_u32(data, off + 4, endian)?,
                sh_flags: u64::from(read_u32(data, off + 8, endian)?),
                sh_addr: u64::from(read_u32(data, off + 12, endian)?),
                sh_offset: u64::from(read_u32(data, off + 16, endian)?),
                sh_size: u64::from(read_u32(data, off + 20, endian)?),
                sh_link: read_u32(data, off + 24, endian)?,
                sh_info: read_u32(data, off + 28, endian)?,
                sh_addralign: u64::from(read_u32(data, off + 32, endian)?),
                sh_entsize: u64::from(read_u32(data, off + 36, endian)?),
                name: Vec::new(),
            })
        }
        ElfClass::Elf64 => {
            if off.checked_add(64)? > data.len() {
                return None;
            }
            Some(ElfSection {
                sh_name: read_u32(data, off, endian)?,
                sh_type: read_u32(data, off + 4, endian)?,
                sh_flags: read_u64(data, off + 8, endian)?,
                sh_addr: read_u64(data, off + 16, endian)?,
                sh_offset: read_u64(data, off + 24, endian)?,
                sh_size: read_u64(data, off + 32, endian)?,
                sh_link: read_u32(data, off + 40, endian)?,
                sh_info: read_u32(data, off + 44, endian)?,
                sh_addralign: read_u64(data, off + 48, endian)?,
                sh_entsize: read_u64(data, off + 56, endian)?,
                name: Vec::new(),
            })
        }
    }
}

fn parse_elf(data: &[u8]) -> Option<ElfObject> {
    if data.len() < 16 || data.get(0..4) != Some(ELF_MAGIC.as_slice()) {
        return None;
    }
    let class = match *data.get(4)? {
        ELFCLASS32 => ElfClass::Elf32,
        ELFCLASS64 => ElfClass::Elf64,
        _ => return None,
    };
    let endian = match *data.get(5)? {
        ELFDATA2LSB => ElfEndian::Little,
        ELFDATA2MSB => ElfEndian::Big,
        _ => return None,
    };

    let (
        e_phoff,
        e_shoff,
        e_ehsize,
        e_phentsize,
        e_phnum,
        e_shentsize,
        e_shnum_raw,
        e_shstrndx_raw,
    ) = match class {
        ElfClass::Elf32 => {
            if data.len() < 52 {
                return None;
            }
            (
                u64::from(read_u32(data, 28, endian)?),
                u64::from(read_u32(data, 32, endian)?),
                read_u16(data, 40, endian)?,
                read_u16(data, 42, endian)?,
                read_u16(data, 44, endian)?,
                read_u16(data, 46, endian)?,
                read_u16(data, 48, endian)?,
                read_u16(data, 50, endian)?,
            )
        }
        ElfClass::Elf64 => {
            if data.len() < 64 {
                return None;
            }
            (
                read_u64(data, 32, endian)?,
                read_u64(data, 40, endian)?,
                read_u16(data, 52, endian)?,
                read_u16(data, 54, endian)?,
                read_u16(data, 56, endian)?,
                read_u16(data, 58, endian)?,
                read_u16(data, 60, endian)?,
                read_u16(data, 62, endian)?,
            )
        }
    };

    let mut prog_headers = Vec::new();
    if e_phnum > 0 && e_phoff > 0 {
        let phoff = usize::try_from(e_phoff).ok()?;
        let phentsize = usize::from(e_phentsize);
        let min_ph = match class {
            ElfClass::Elf32 => 32,
            ElfClass::Elf64 => 56,
        };
        if phentsize < min_ph {
            return None;
        }
        let ph_total = phentsize.checked_mul(usize::from(e_phnum))?;
        if phoff.checked_add(ph_total)? > data.len() {
            return None;
        }
        prog_headers.reserve(usize::from(e_phnum));
        for i in 0..usize::from(e_phnum) {
            let off = phoff.checked_add(i.checked_mul(phentsize)?)?;
            let (p_offset, p_filesz) = match class {
                ElfClass::Elf32 => (
                    u64::from(read_u32(data, off + 4, endian)?),
                    u64::from(read_u32(data, off + 16, endian)?),
                ),
                ElfClass::Elf64 => (
                    read_u64(data, off + 8, endian)?,
                    read_u64(data, off + 32, endian)?,
                ),
            };
            prog_headers.push(ElfProgHeader { p_offset, p_filesz });
        }
    }

    let mut sections = Vec::new();
    let mut e_shnum = usize::from(e_shnum_raw);
    let mut e_shstrndx = usize::from(e_shstrndx_raw);

    if e_shoff > 0 {
        let shoff = usize::try_from(e_shoff).ok()?;
        let shentsize = usize::from(e_shentsize);
        let min_sh = match class {
            ElfClass::Elf32 => 40,
            ElfClass::Elf64 => 64,
        };
        if shentsize < min_sh {
            return None;
        }
        if e_shnum == 0 {
            let sec0 = parse_elf_section_raw(data, shoff, class, endian)?;
            e_shnum = usize::try_from(sec0.sh_size).ok()?;
            if e_shstrndx == usize::from(SHN_XINDEX as u16) {
                e_shstrndx = usize::try_from(sec0.sh_link).ok()?;
            }
        } else if e_shstrndx == usize::from(SHN_XINDEX as u16) {
            let sec0 = parse_elf_section_raw(data, shoff, class, endian)?;
            e_shstrndx = usize::try_from(sec0.sh_link).ok()?;
        }

        let sh_total = shentsize.checked_mul(e_shnum)?;
        if shoff.checked_add(sh_total)? > data.len() {
            return None;
        }
        sections.reserve(e_shnum);
        for i in 0..e_shnum {
            let off = shoff.checked_add(i.checked_mul(shentsize)?)?;
            sections.push(parse_elf_section_raw(data, off, class, endian)?);
        }

        if e_shstrndx < sections.len() && sections[e_shstrndx].sh_type != SHT_NOBITS {
            let str_off = usize::try_from(sections[e_shstrndx].sh_offset).ok()?;
            let str_size = usize::try_from(sections[e_shstrndx].sh_size).ok()?;
            if let Some(shstrtab) = str_off
                .checked_add(str_size)
                .and_then(|end| data.get(str_off..end))
            {
                for sec in &mut sections {
                    let name_off = usize::try_from(sec.sh_name).ok().unwrap_or(usize::MAX);
                    sec.name = cstr_from_table(shstrtab, name_off).to_vec();
                }
            }
        }
    }

    Some(ElfObject {
        header: ElfHeader {
            class,
            endian,
            e_phoff,
            e_ehsize,
            e_phentsize,
            e_phnum,
            e_shstrndx,
        },
        prog_headers,
        sections,
    })
}

fn section_bytes<'a>(data: &'a [u8], sec: &ElfSection) -> Option<&'a [u8]> {
    if sec.sh_type == SHT_NOBITS {
        return Some(&[]);
    }
    let off = usize::try_from(sec.sh_offset).ok()?;
    let size = usize::try_from(sec.sh_size).ok()?;
    let end = off.checked_add(size)?;
    data.get(off..end)
}

fn parse_elf_symbols(data: &[u8], obj: &ElfObject, symtab_idx: usize) -> Option<Vec<ElfSymbol>> {
    let symsec = obj.sections.get(symtab_idx)?;
    let symbytes = section_bytes(data, symsec)?;
    let strtab_idx = usize::try_from(symsec.sh_link).ok()?;
    let strsec = obj.sections.get(strtab_idx)?;
    let strbytes = section_bytes(data, strsec)?;

    let default_entsize = match obj.header.class {
        ElfClass::Elf32 => 16usize,
        ElfClass::Elf64 => 24usize,
    };
    let entsize = if symsec.sh_entsize == 0 {
        default_entsize
    } else {
        usize::try_from(symsec.sh_entsize).ok()?
    };
    if entsize < default_entsize {
        return None;
    }

    let shndx_table: Option<&[u8]> = obj
        .sections
        .iter()
        .find(|s| s.sh_type == SHT_SYMTAB_SHNDX && s.sh_link as usize == symtab_idx)
        .and_then(|s| section_bytes(data, s));

    let count = symbytes.len() / entsize;
    let endian = obj.header.endian;
    let mut out = Vec::with_capacity(count);

    for i in 0..count {
        let off = i.checked_mul(entsize)?;
        let (st_name, st_info, raw_shndx, st_value, st_size) = match obj.header.class {
            ElfClass::Elf32 => (
                read_u32(symbytes, off, endian)?,
                *symbytes.get(off + 12)?,
                u32::from(read_u16(symbytes, off + 14, endian)?),
                u64::from(read_u32(symbytes, off + 4, endian)?),
                u64::from(read_u32(symbytes, off + 8, endian)?),
            ),
            ElfClass::Elf64 => (
                read_u32(symbytes, off, endian)?,
                *symbytes.get(off + 4)?,
                u32::from(read_u16(symbytes, off + 6, endian)?),
                read_u64(symbytes, off + 8, endian)?,
                read_u64(symbytes, off + 16, endian)?,
            ),
        };

        let st_shndx = if raw_shndx == SHN_XINDEX {
            if let Some(ext) = shndx_table {
                read_u32(ext, i.checked_mul(4)?, endian).unwrap_or(raw_shndx)
            } else {
                raw_shndx
            }
        } else {
            raw_shndx
        };

        let name = if st_name == 0 {
            Vec::new()
        } else {
            cstr_from_table(strbytes, usize::try_from(st_name).ok()?).to_vec()
        };

        out.push(ElfSymbol {
            name,
            st_info,
            st_shndx,
            st_value,
            st_size,
        });
    }

    Some(out)
}

/// Extract exported defined global/weak symbol names for an `ar` `/` symbol directory.
fn collect_ar_exported_symbols(data: &[u8]) -> Vec<Vec<u8>> {
    let Some(obj) = parse_elf(data) else {
        return Vec::new();
    };
    let Some((sym_idx, _)) = obj
        .sections
        .iter()
        .enumerate()
        .find(|(_, s)| s.sh_type == SHT_SYMTAB)
    else {
        return Vec::new();
    };
    let Some(syms) = parse_elf_symbols(data, &obj, sym_idx) else {
        return Vec::new();
    };
    let mut names = Vec::new();
    for sym in syms.into_iter().skip(1) {
        let bind = sym.st_info >> 4;
        if (bind == STB_GLOBAL || bind == STB_WEAK || bind == STB_GNU_UNIQUE)
            && sym.st_shndx != SHN_UNDEF
            && !sym.name.is_empty()
        {
            names.push(sym.name);
        }
    }
    names
}

// ============================================================================
// Archive (`!<arch>\n`) parser & writer
// ============================================================================

#[derive(Clone, Debug)]
struct ArMember {
    name: Vec<u8>,
    mtime: i64,
    uid: u32,
    gid: u32,
    mode: u32,
    data: Vec<u8>,
}

#[derive(Clone, Debug)]
struct ArSymtabEntry {
    offset: u32,
    name: Vec<u8>,
}

#[derive(Clone, Debug)]
struct ArArchive {
    symtab: Vec<ArSymtabEntry>,
    members: Vec<ArMember>,
}

fn parse_ar_dec_field(field: &[u8]) -> Option<u64> {
    let s = trim_ascii_ws(field);
    if s.is_empty() {
        return Some(0);
    }
    parse_u64_ascii(s)
}

fn parse_ar_oct_field(field: &[u8]) -> Option<u32> {
    let s = trim_ascii_ws(field);
    if s.is_empty() {
        return Some(0o100644);
    }
    parse_octal_u32(s)
}

fn parse_ar_symtab(payload: &[u8]) -> Option<Vec<ArSymtabEntry>> {
    if payload.len() < 4 {
        return None;
    }
    let count = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]) as usize;
    let offsets_end = 4usize.checked_add(count.checked_mul(4)?)?;
    if offsets_end > payload.len() {
        return None;
    }
    let mut pos = offsets_end;
    let mut entries = Vec::with_capacity(count);
    for i in 0..count {
        let off_pos = 4usize.checked_add(i.checked_mul(4)?)?;
        let off_bytes = payload.get(off_pos..off_pos + 4)?;
        let member_off = u32::from_be_bytes([off_bytes[0], off_bytes[1], off_bytes[2], off_bytes[3]]);
        let tail = payload.get(pos..)?;
        let nul = tail.iter().position(|&b| b == 0)?;
        let name = tail[..nul].to_vec();
        pos = pos.checked_add(nul + 1)?;
        entries.push(ArSymtabEntry {
            offset: member_off,
            name,
        });
    }
    Some(entries)
}

fn decode_gnu_longname(table: &[u8], off: usize) -> Option<Vec<u8>> {
    let tail = table.get(off..)?;
    let end = tail
        .iter()
        .position(|&b| b == b'/' || b == b'\n' || b == 0)
        .unwrap_or(tail.len());
    Some(tail[..end].to_vec())
}

fn parse_ar_archive(data: &[u8]) -> Result<ArArchive, &'static [u8]> {
    if data.len() < AR_MAGIC.len() {
        return Err(b"file format not recognized");
    }
    if data.get(0..8) == Some(AR_THIN_MAGIC.as_slice()) {
        return Err(b"thin archives are not supported");
    }
    if data.get(0..8) != Some(AR_MAGIC.as_slice()) {
        return Err(b"file format not recognized");
    }

    let mut pos = AR_MAGIC.len();
    let mut longnames: Vec<u8> = Vec::new();
    let mut symtab: Vec<ArSymtabEntry> = Vec::new();
    let mut members: Vec<ArMember> = Vec::new();

    while pos < data.len() {
        // Allow optional padding newline if misaligned
        if pos + 1 == data.len() && data[pos] == b'\n' {
            break;
        }
        let hdr = data
            .get(pos..pos.saturating_add(AR_HDR_SIZE))
            .ok_or(b"truncated archive header".as_slice())?;
        if &hdr[58..60] != AR_FMAG {
            return Err(b"malformed archive header");
        }

        let raw_name = trim_ascii_spaces_end(&hdr[0..16]);
        let mtime = parse_ar_dec_field(&hdr[16..28])
            .and_then(|v| i64::try_from(v).ok())
            .ok_or(b"invalid archive mtime".as_slice())?;
        let uid = parse_ar_dec_field(&hdr[28..34])
            .and_then(|v| u32::try_from(v).ok())
            .ok_or(b"invalid archive uid".as_slice())?;
        let gid = parse_ar_dec_field(&hdr[34..40])
            .and_then(|v| u32::try_from(v).ok())
            .ok_or(b"invalid archive gid".as_slice())?;
        let mode = parse_ar_oct_field(&hdr[40..48]).ok_or(b"invalid archive mode".as_slice())?;
        let size = parse_ar_dec_field(&hdr[48..58])
            .and_then(|v| usize::try_from(v).ok())
            .ok_or(b"invalid archive member size".as_slice())?;

        let payload_start = pos
            .checked_add(AR_HDR_SIZE)
            .ok_or(b"archive offset overflow".as_slice())?;
        let payload_end = payload_start
            .checked_add(size)
            .ok_or(b"archive size overflow".as_slice())?;
        let payload = data
            .get(payload_start..payload_end)
            .ok_or(b"truncated archive member".as_slice())?;

        pos = if size % 2 == 1 && payload_end < data.len() {
            payload_end + 1
        } else {
            payload_end
        };

        if raw_name == b"/" {
            if let Some(parsed) = parse_ar_symtab(payload) {
                symtab = parsed;
            }
            continue;
        }
        if raw_name == b"/SYM64/" {
            continue;
        }
        if raw_name == b"//" {
            longnames = payload.to_vec();
            continue;
        }
        if raw_name == b"__.SYMDEF"
            || raw_name == b"__.SYMDEF SORTED"
            || raw_name == b"__.SYMDEF_64"
            || raw_name == b"__.SYMDEF_64 SORTED"
        {
            continue;
        }

        let (name, member_data) = if let Some(rest) = raw_name.strip_prefix(b"#1/") {
            let name_len =
                parse_usize_ascii(rest).ok_or(b"invalid BSD long member name".as_slice())?;
            if name_len > payload.len() {
                return Err(b"truncated BSD long member name");
            }
            let raw_bsd = &payload[..name_len];
            let nul_end = raw_bsd.iter().position(|&b| b == 0).unwrap_or(raw_bsd.len());
            (raw_bsd[..nul_end].to_vec(), payload[name_len..].to_vec())
        } else if let Some(rest) = raw_name.strip_prefix(b"/") {
            let off = parse_usize_ascii(rest).ok_or(b"invalid GNU long name offset".as_slice())?;
            let decoded =
                decode_gnu_longname(&longnames, off).ok_or(b"invalid GNU long name entry".as_slice())?;
            (decoded, payload.to_vec())
        } else {
            let stripped = raw_name.strip_suffix(b"/").unwrap_or(raw_name);
            (stripped.to_vec(), payload.to_vec())
        };

        members.push(ArMember {
            name,
            mtime,
            uid,
            gid,
            mode,
            data: member_data,
        });
    }

    Ok(ArArchive { symtab, members })
}

fn push_ar_hdr_field_dec(out: &mut Vec<u8>, val: u64, width: usize) {
    let mut tmp = Vec::with_capacity(width);
    push_u64_decimal(&mut tmp, val);
    let len = tmp.len().min(width);
    out.extend_from_slice(&tmp[..len]);
    for _ in len..width {
        out.push(b' ');
    }
}

fn push_ar_hdr_field_oct(out: &mut Vec<u8>, val: u32, width: usize) {
    let mut tmp = Vec::with_capacity(width);
    push_u64_octal(&mut tmp, u64::from(val));
    let len = tmp.len().min(width);
    out.extend_from_slice(&tmp[..len]);
    for _ in len..width {
        out.push(b' ');
    }
}

fn push_ar_header(
    out: &mut Vec<u8>,
    name_field: &[u8],
    mtime: i64,
    uid: u32,
    gid: u32,
    mode: u32,
    size: usize,
) {
    let name_len = name_field.len().min(16);
    out.extend_from_slice(&name_field[..name_len]);
    for _ in name_len..16 {
        out.push(b' ');
    }
    let mtime_u = u64::try_from(mtime.max(0)).unwrap_or(0);
    push_ar_hdr_field_dec(out, mtime_u, 12);
    push_ar_hdr_field_dec(out, u64::from(uid), 6);
    push_ar_hdr_field_dec(out, u64::from(gid), 6);
    push_ar_hdr_field_oct(out, mode, 8);
    push_ar_hdr_field_dec(out, size as u64, 10);
    out.extend_from_slice(AR_FMAG);
}

fn needs_gnu_longname(name: &[u8]) -> bool {
    name.len() > 15 || name.contains(&b'/') || name.contains(&b' ')
}

fn build_ar_archive(members: &[ArMember], include_symtab: bool) -> Result<Vec<u8>, &'static [u8]> {
    // 1. Build GNU `//` longname table and per-member 16-byte header name fields.
    let mut longnames = Vec::new();
    let mut hdr_names: Vec<Vec<u8>> = Vec::with_capacity(members.len());
    for m in members {
        if needs_gnu_longname(&m.name) {
            let off = longnames.len();
            longnames.extend_from_slice(&m.name);
            longnames.extend_from_slice(b"/\n");
            let mut tag = Vec::with_capacity(16);
            tag.push(b'/');
            push_u64_decimal(&mut tag, off as u64);
            hdr_names.push(tag);
        } else {
            let mut tag = Vec::with_capacity(16);
            tag.extend_from_slice(&m.name);
            tag.push(b'/');
            hdr_names.push(tag);
        }
    }

    // 2. Collect symbols from each ELF member.
    let mut sym_entries: Vec<(usize, Vec<u8>)> = Vec::new();
    if include_symtab {
        for (idx, m) in members.iter().enumerate() {
            let syms = collect_ar_exported_symbols(&m.data);
            for sym in syms {
                sym_entries.push((idx, sym));
            }
        }
    }

    let write_symtab = include_symtab && (!sym_entries.is_empty() || members.is_empty());
    let symtab_body_size = if write_symtab {
        let mut sz = sym_entries
            .len()
            .checked_mul(4)
            .and_then(|v| 4usize.checked_add(v))
            .ok_or(b"symbol directory size overflow".as_slice())?;
        for (_, sym) in &sym_entries {
            sz = sz
                .checked_add(sym.len() + 1)
                .ok_or(b"symbol directory size overflow".as_slice())?;
        }
        sz
    } else {
        0
    };

    // 3. Calculate exact byte offsets of every regular member.
    let mut cur_off = AR_MAGIC.len();
    if write_symtab {
        cur_off = cur_off
            .checked_add(AR_HDR_SIZE)
            .and_then(|v| v.checked_add(symtab_body_size))
            .and_then(|v| v.checked_add(symtab_body_size & 1))
            .ok_or(b"archive offset overflow".as_slice())?;
    }
    if !longnames.is_empty() {
        cur_off = cur_off
            .checked_add(AR_HDR_SIZE)
            .and_then(|v| v.checked_add(longnames.len()))
            .and_then(|v| v.checked_add(longnames.len() & 1))
            .ok_or(b"archive offset overflow".as_slice())?;
    }

    let mut member_offsets = Vec::with_capacity(members.len());
    for m in members {
        member_offsets.push(cur_off);
        cur_off = cur_off
            .checked_add(AR_HDR_SIZE)
            .and_then(|v| v.checked_add(m.data.len()))
            .and_then(|v| v.checked_add(m.data.len() & 1))
            .ok_or(b"archive size overflow".as_slice())?;
    }

    // 4. Emit archive bytes.
    let mut out = Vec::with_capacity(cur_off);
    out.extend_from_slice(AR_MAGIC);

    if write_symtab {
        push_ar_header(&mut out, b"/", 0, 0, 0, 0, symtab_body_size);
        let cnt = u32::try_from(sym_entries.len())
            .map_err(|_| b"too many archive symbols".as_slice())?;
        out.extend_from_slice(&cnt.to_be_bytes());
        for (member_idx, _) in &sym_entries {
            let off_u32 = u32::try_from(member_offsets[*member_idx])
                .map_err(|_| b"archive exceeds 4GiB symbol offset limit".as_slice())?;
            out.extend_from_slice(&off_u32.to_be_bytes());
        }
        for (_, sym) in &sym_entries {
            out.extend_from_slice(sym);
            out.push(0);
        }
        if symtab_body_size % 2 == 1 {
            out.push(b'\n');
        }
    }

    if !longnames.is_empty() {
        push_ar_header(&mut out, b"//", 0, 0, 0, 0, longnames.len());
        out.extend_from_slice(&longnames);
        if longnames.len() % 2 == 1 {
            out.push(b'\n');
        }
    }

    for (idx, m) in members.iter().enumerate() {
        push_ar_header(
            &mut out,
            &hdr_names[idx],
            m.mtime,
            m.uid,
            m.gid,
            m.mode,
            m.data.len(),
        );
        out.extend_from_slice(&m.data);
        if m.data.len() % 2 == 1 {
            out.push(b'\n');
        }
    }

    Ok(out)
}

// ============================================================================
// 1. `ar` — create and maintain library archives
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ArOp {
    Delete,
    Move,
    Print,
    QuickAppend,
    Replace,
    Table,
    Extract,
    SymtabOnly,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ArPosMode {
    None,
    After,
    Before,
}

#[derive(Default)]
struct ArOpts {
    op: Option<ArOp>,
    pos_mode: ArPosMode,
    create_quiet: bool,
    no_overwrite: bool,
    truncate_names: bool,
    symtab: bool,
    no_symtab: bool,
    update_newer: bool,
    verbose: bool,
}

impl Default for ArPosMode {
    fn default() -> Self {
        Self::None
    }
}

fn apply_ar_flag(opts: &mut ArOpts, ch: u8) -> Result<(), Vec<u8>> {
    let set_op = |opts: &mut ArOpts, new_op: ArOp| -> Result<(), Vec<u8>> {
        if let Some(prev) = opts.op {
            if prev != new_op {
                return Err(b"two different operation options specified".to_vec());
            }
        }
        opts.op = Some(new_op);
        Ok(())
    };

    match ch {
        b'd' => set_op(opts, ArOp::Delete)?,
        b'm' => set_op(opts, ArOp::Move)?,
        b'p' => set_op(opts, ArOp::Print)?,
        b'q' => set_op(opts, ArOp::QuickAppend)?,
        b'r' => set_op(opts, ArOp::Replace)?,
        b't' => set_op(opts, ArOp::Table)?,
        b'x' => set_op(opts, ArOp::Extract)?,
        b'a' => opts.pos_mode = ArPosMode::After,
        b'b' | b'i' => opts.pos_mode = ArPosMode::Before,
        b'c' => opts.create_quiet = true,
        b'C' => opts.no_overwrite = true,
        b'l' => {}
        b's' => opts.symtab = true,
        b'S' => opts.no_symtab = true,
        b'T' => opts.truncate_names = true,
        b'u' => opts.update_newer = true,
        b'v' => opts.verbose = true,
        other => {
            return Err(format!("invalid option -- '{}'", other as char).into_bytes());
        }
    }
    Ok(())
}

fn format_ar_mode(mode: u32) -> [u8; 9] {
    let mut s = [b'-'; 9];
    if mode & 0o400 != 0 { s[0] = b'r'; }
    if mode & 0o200 != 0 { s[1] = b'w'; }
    if mode & 0o100 != 0 {
        s[2] = if mode & 0o4000 != 0 { b's' } else { b'x' };
    } else if mode & 0o4000 != 0 {
        s[2] = b'S';
    }
    if mode & 0o040 != 0 { s[3] = b'r'; }
    if mode & 0o020 != 0 { s[4] = b'w'; }
    if mode & 0o010 != 0 {
        s[5] = if mode & 0o2000 != 0 { b's' } else { b'x' };
    } else if mode & 0o2000 != 0 {
        s[5] = b'S';
    }
    if mode & 0o004 != 0 { s[6] = b'r'; }
    if mode & 0o002 != 0 { s[7] = b'w'; }
    if mode & 0o001 != 0 {
        s[8] = if mode & 0o1000 != 0 { b't' } else { b'x' };
    } else if mode & 0o1000 != 0 {
        s[8] = b'T';
    }
    s
}

fn format_ar_verbose_line(m: &ArMember, display_name: &[u8]) -> Vec<u8> {
    let perms = format_ar_mode(m.mode);
    let (year, month, day, hour, min, _) = unix_to_ymd_hms_utc(m.mtime);
    let mon_idx = usize::try_from(month.saturating_sub(1)).unwrap_or(0).min(11);
    let mon = core::str::from_utf8(MONTH_ABBR[mon_idx]).unwrap_or("Jan");
    let perms_str = core::str::from_utf8(&perms).unwrap_or("rw-r--r--");
    let mut line = format!(
        "{} {}/{} {:6} {} {:2} {:02}:{:02} {:4} ",
        perms_str,
        m.uid,
        m.gid,
        m.data.len(),
        mon,
        day,
        hour,
        min,
        year
    )
    .into_bytes();
    line.extend_from_slice(display_name);
    line.push(b'\n');
    line
}

fn should_write_ar_symtab(opts: &ArOpts, members: &[ArMember]) -> bool {
    if opts.no_symtab {
        return false;
    }
    if opts.symtab {
        return true;
    }
    members.iter().any(|m| is_elf_magic(&m.data))
}

/// POSIX `ar` utility.
pub fn run_ar(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    for &arg in args {
        if arg == b"--" {
            break;
        }
        if arg == b"--help" {
            let msg = b"Usage: ar [-]{dmpqrtx}[abcCilsuTv] [posname] archive [file...]\n";
            return match write_stdout_checked(sys, program_name, msg, 1) {
                Ok(()) => 0,
                Err(rc) => rc,
            };
        }
        if arg == b"--version" {
            let msg = b"ar (rustbox) 1.0\n";
            return match write_stdout_checked(sys, program_name, msg, 1) {
                Ok(()) => 0,
                Err(rc) => rc,
            };
        }
    }

    let mut opts = ArOpts::default();
    let mut operands: Vec<&[u8]> = Vec::new();
    let mut i = 0usize;
    let mut saw_dashdash = false;

    // Keyletter mode: first argument without leading '-' is treated as option keyletters.
    if let Some(&first) = args.first() {
        if !first.starts_with(b"-") && !first.is_empty() {
            for &ch in first {
                if let Err(msg) = apply_ar_flag(&mut opts, ch) {
                    emit_diag(sys, program_name, None, &msg);
                    return 1;
                }
            }
            i = 1;
        }
    }

    while i < args.len() {
        let arg = args[i];
        i += 1;
        if saw_dashdash {
            operands.push(arg);
            continue;
        }
        if arg == b"--" {
            saw_dashdash = true;
            continue;
        }
        if arg.starts_with(b"-") && arg.len() > 1 {
            if arg.starts_with(b"--") {
                let msg = format!(
                    "unrecognized option '{}'",
                    alloc::string::String::from_utf8_lossy(arg)
                );
                emit_diag(sys, program_name, None, msg.as_bytes());
                return 1;
            }
            for &ch in &arg[1..] {
                if let Err(msg) = apply_ar_flag(&mut opts, ch) {
                    emit_diag(sys, program_name, None, &msg);
                    return 1;
                }
            }
        } else {
            operands.push(arg);
        }
    }

    let op = match opts.op {
        Some(o) => o,
        None if opts.symtab => ArOp::SymtabOnly,
        None => {
            emit_diag(sys, program_name, None, b"no operation specified");
            return 1;
        }
    };

    let mut op_idx = 0usize;
    let posname: Option<&[u8]> = if opts.pos_mode != ArPosMode::None {
        if op_idx >= operands.len() {
            emit_diag(sys, program_name, None, b"missing posname operand");
            return 1;
        }
        let p = operands[op_idx];
        op_idx += 1;
        Some(p)
    } else {
        None
    };

    if op_idx >= operands.len() {
        emit_diag(sys, program_name, None, b"missing archive operand");
        return 1;
    }
    let archive_path = operands[op_idx];
    let file_operands = &operands[op_idx + 1..];

    let (mut archive, archive_existed) = match sys.read_file(archive_path) {
        Ok(bytes) => {
            if bytes.is_empty() && matches!(op, ArOp::Replace | ArOp::QuickAppend) {
                (
                    ArArchive {
                        symtab: Vec::new(),
                        members: Vec::new(),
                    },
                    true,
                )
            } else {
                match parse_ar_archive(&bytes) {
                    Ok(ar) => (ar, true),
                    Err(msg) => {
                        let full = format!(
                            "{}: {}",
                            alloc::string::String::from_utf8_lossy(archive_path),
                            alloc::string::String::from_utf8_lossy(msg)
                        );
                        emit_diag(sys, program_name, None, full.as_bytes());
                        return 1;
                    }
                }
            }
        }
        Err(ENOENT) if matches!(op, ArOp::Replace | ArOp::QuickAppend) => {
            if !opts.create_quiet {
                let mut msg = b"creating ".to_vec();
                msg.extend_from_slice(archive_path);
                emit_diag(sys, program_name, None, &msg);
            }
            (
                ArArchive {
                    symtab: Vec::new(),
                    members: Vec::new(),
                },
                false,
            )
        }
        Err(errno) => {
            emit_diag(sys, program_name, Some(errno), archive_path);
            return 1;
        }
    };

    let mut exit_code = 0i32;

    match op {
        ArOp::Table => {
            let mut out = Vec::new();
            if file_operands.is_empty() {
                for m in &archive.members {
                    if opts.verbose {
                        out.extend_from_slice(&format_ar_verbose_line(m, &m.name));
                    } else {
                        out.extend_from_slice(&m.name);
                        out.push(b'\n');
                    }
                }
            } else {
                let mut matched = vec![false; archive.members.len()];
                for &req in file_operands {
                    let needle = basename_bytes(req);
                    if let Some((idx, m)) = archive
                        .members
                        .iter()
                        .enumerate()
                        .find(|(idx, m)| !matched[*idx] && m.name.as_slice() == needle)
                    {
                        matched[idx] = true;
                        if opts.verbose {
                            out.extend_from_slice(&format_ar_verbose_line(m, req));
                        } else {
                            out.extend_from_slice(req);
                            out.push(b'\n');
                        }
                    } else {
                        let msg = format!(
                            "no entry {} in archive",
                            alloc::string::String::from_utf8_lossy(req)
                        );
                        emit_diag(sys, program_name, None, msg.as_bytes());
                        exit_code = 1;
                    }
                }
            }
            if let Err(rc) = write_stdout_checked(sys, program_name, &out, 1) {
                return rc;
            }
            if opts.symtab && archive_existed {
                // POSIX `-ts`: regenerate symbol table if requested.
                if let Ok(encoded) = build_ar_archive(&archive.members, true) {
                    if let Err(errno) = write_all_file_mode(sys, archive_path, &encoded, 0o666, false) {
                        emit_diag(sys, program_name, Some(errno), archive_path);
                        return 1;
                    }
                }
            }
            return exit_code;
        }
        ArOp::Print => {
            let mut out = Vec::new();
            if file_operands.is_empty() {
                for m in &archive.members {
                    if opts.verbose {
                        out.extend_from_slice(b"\n<");
                        out.extend_from_slice(&m.name);
                        out.extend_from_slice(b">\n\n");
                    }
                    out.extend_from_slice(&m.data);
                }
            } else {
                for &req in file_operands {
                    let needle = basename_bytes(req);
                    if let Some(m) = archive.members.iter().find(|m| m.name.as_slice() == needle) {
                        if opts.verbose {
                            out.extend_from_slice(b"\n<");
                            out.extend_from_slice(req);
                            out.extend_from_slice(b">\n\n");
                        }
                        out.extend_from_slice(&m.data);
                    } else {
                        let msg = format!(
                            "no entry {} in archive",
                            alloc::string::String::from_utf8_lossy(req)
                        );
                        emit_diag(sys, program_name, None, msg.as_bytes());
                        exit_code = 1;
                    }
                }
            }
            if let Err(rc) = write_stdout_checked(sys, program_name, &out, 1) {
                return rc;
            }
            return exit_code;
        }
        ArOp::Extract => {
            let max_name = sys.statfs_namelen(b".").unwrap_or(255);
            let mut to_extract: Vec<(&ArMember, &[u8])> = Vec::new();
            if file_operands.is_empty() {
                for m in &archive.members {
                    to_extract.push((m, m.name.as_slice()));
                }
            } else {
                for &req in file_operands {
                    let needle = basename_bytes(req);
                    if let Some(m) = archive.members.iter().find(|m| m.name.as_slice() == needle) {
                        to_extract.push((m, req));
                    } else {
                        let msg = format!(
                            "no entry {} in archive",
                            alloc::string::String::from_utf8_lossy(req)
                        );
                        emit_diag(sys, program_name, None, msg.as_bytes());
                        exit_code = 1;
                    }
                }
            }

            let mut out = Vec::new();
            for (m, display_name) in to_extract {
                let mut target_name = m.name.clone();
                if target_name.is_empty()
                    || target_name == b"."
                    || target_name == b".."
                    || target_name.iter().any(|&b| b == b'/' || b == 0)
                {
                    emit_diag(sys, program_name, None, b"invalid archive member name");
                    exit_code = 1;
                    continue;
                }
                if target_name.len() > max_name {
                    if opts.truncate_names {
                        target_name.truncate(max_name);
                    } else {
                        emit_diag(sys, program_name, None, b"filename too long");
                        exit_code = 1;
                        continue;
                    }
                }
                match write_all_file_mode(
                    sys,
                    &target_name,
                    &m.data,
                    m.mode & 0o777,
                    opts.no_overwrite,
                ) {
                    Ok(()) => {
                        if opts.verbose {
                            out.extend_from_slice(b"x - ");
                            out.extend_from_slice(display_name);
                            out.push(b'\n');
                        }
                    }
                    Err(errno) => {
                        emit_diag(sys, program_name, Some(errno), &target_name);
                        exit_code = 1;
                    }
                }
            }
            if !out.is_empty() {
                if let Err(rc) = write_stdout_checked(sys, program_name, &out, 1) {
                    return rc;
                }
            }
            return exit_code;
        }
        ArOp::Delete => {
            let mut out = Vec::new();
            for &req in file_operands {
                let needle = basename_bytes(req);
                if let Some(idx) = archive
                    .members
                    .iter()
                    .position(|m| m.name.as_slice() == needle)
                {
                    archive.members.remove(idx);
                    if opts.verbose {
                        out.extend_from_slice(b"d - ");
                        out.extend_from_slice(req);
                        out.push(b'\n');
                    }
                }
            }
            if !out.is_empty() {
                if let Err(rc) = write_stdout_checked(sys, program_name, &out, 1) {
                    return rc;
                }
            }
        }
        ArOp::QuickAppend => {
            let mut out = Vec::new();
            for &req in file_operands {
                let data = match sys.read_file(req) {
                    Ok(d) => d,
                    Err(errno) => {
                        emit_diag(sys, program_name, Some(errno), req);
                        return 1;
                    }
                };
                let st = sys.stat(req, true).unwrap_or_default();
                let mode = if st.mode == 0 { 0o100644 } else { st.mode };
                archive.members.push(ArMember {
                    name: basename_bytes(req).to_vec(),
                    mtime: st.mtime_sec,
                    uid: st.uid,
                    gid: st.gid,
                    mode,
                    data,
                });
                if opts.verbose {
                    out.extend_from_slice(b"a - ");
                    out.extend_from_slice(req);
                    out.push(b'\n');
                }
            }
            if !out.is_empty() {
                if let Err(rc) = write_stdout_checked(sys, program_name, &out, 1) {
                    return rc;
                }
            }
        }
        ArOp::Replace => {
            let mut out = Vec::new();
            let mut to_insert: Vec<ArMember> = Vec::new();
            for &req in file_operands {
                let data = match sys.read_file(req) {
                    Ok(d) => d,
                    Err(errno) => {
                        emit_diag(sys, program_name, Some(errno), req);
                        return 1;
                    }
                };
                let st = sys.stat(req, true).unwrap_or_default();
                let mode = if st.mode == 0 { 0o100644 } else { st.mode };
                let member = ArMember {
                    name: basename_bytes(req).to_vec(),
                    mtime: st.mtime_sec,
                    uid: st.uid,
                    gid: st.gid,
                    mode,
                    data,
                };
                if let Some(existing) = archive
                    .members
                    .iter_mut()
                    .find(|m| m.name.as_slice() == member.name.as_slice())
                {
                    if opts.update_newer && member.mtime < existing.mtime {
                        continue;
                    }
                    *existing = member;
                    if opts.verbose {
                        out.extend_from_slice(b"r - ");
                        out.extend_from_slice(req);
                        out.push(b'\n');
                    }
                } else {
                    if opts.verbose {
                        out.extend_from_slice(b"a - ");
                        out.extend_from_slice(req);
                        out.push(b'\n');
                    }
                    to_insert.push(member);
                }
            }

            if !to_insert.is_empty() {
                match (opts.pos_mode, posname) {
                    (ArPosMode::After, Some(pos_name)) => {
                        let needle = basename_bytes(pos_name);
                        let Some(idx) = archive
                            .members
                            .iter()
                            .position(|m| m.name.as_slice() == needle)
                        else {
                            emit_diag(sys, program_name, None, b"position member not found");
                            return 1;
                        };
                        let insert_at = idx + 1;
                        for (k, m) in to_insert.into_iter().enumerate() {
                            archive.members.insert(insert_at + k, m);
                        }
                    }
                    (ArPosMode::Before, Some(pos_name)) => {
                        let needle = basename_bytes(pos_name);
                        let Some(idx) = archive
                            .members
                            .iter()
                            .position(|m| m.name.as_slice() == needle)
                        else {
                            emit_diag(sys, program_name, None, b"position member not found");
                            return 1;
                        };
                        for (k, m) in to_insert.into_iter().enumerate() {
                            archive.members.insert(idx + k, m);
                        }
                    }
                    _ => {
                        archive.members.extend(to_insert);
                    }
                }
            }
            if !out.is_empty() {
                if let Err(rc) = write_stdout_checked(sys, program_name, &out, 1) {
                    return rc;
                }
            }
        }
        ArOp::Move => {
            let mut moved: Vec<ArMember> = Vec::new();
            for &req in file_operands {
                let needle = basename_bytes(req);
                if let Some(idx) = archive
                    .members
                    .iter()
                    .position(|m| m.name.as_slice() == needle)
                {
                    moved.push(archive.members.remove(idx));
                } else {
                    let msg = format!(
                        "no entry {} in archive",
                        alloc::string::String::from_utf8_lossy(req)
                    );
                    emit_diag(sys, program_name, None, msg.as_bytes());
                    return 1;
                }
            }
            match (opts.pos_mode, posname) {
                (ArPosMode::After, Some(pos_name)) => {
                    let needle = basename_bytes(pos_name);
                    let Some(idx) = archive
                        .members
                        .iter()
                        .position(|m| m.name.as_slice() == needle)
                    else {
                        emit_diag(sys, program_name, None, b"position member not found");
                        return 1;
                    };
                    for (k, m) in moved.into_iter().enumerate() {
                        archive.members.insert(idx + 1 + k, m);
                    }
                }
                (ArPosMode::Before, Some(pos_name)) => {
                    let needle = basename_bytes(pos_name);
                    let Some(idx) = archive
                        .members
                        .iter()
                        .position(|m| m.name.as_slice() == needle)
                    else {
                        emit_diag(sys, program_name, None, b"position member not found");
                        return 1;
                    };
                    for (k, m) in moved.into_iter().enumerate() {
                        archive.members.insert(idx + k, m);
                    }
                }
                _ => {
                    archive.members.extend(moved);
                }
            }
        }
        ArOp::SymtabOnly => {}
    }

    let include_symtab = should_write_ar_symtab(&opts, &archive.members);
    let encoded = match build_ar_archive(&archive.members, include_symtab) {
        Ok(bytes) => bytes,
        Err(msg) => {
            emit_diag(sys, program_name, None, msg);
            return 1;
        }
    };
    let mode = sys
        .stat(archive_path, true)
        .map(|s| s.mode & 0o777)
        .unwrap_or(0o666);
    if let Err(errno) = write_all_file_mode(sys, archive_path, &encoded, mode, false) {
        emit_diag(sys, program_name, Some(errno), archive_path);
        return 1;
    }

    exit_code
}

// ============================================================================
// 2. `nm` — list symbols from object files and archives
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NmFormat {
    Bsd,
    Posix,
    Sysv,
}

struct NmOpts {
    print_file_name: bool,
    externals_and_statics: bool,
    format: NmFormat,
    external_only: bool,
    no_sort: bool,
    reverse_sort: bool,
    print_armap: bool,
    radix: NumRadix,
    undefined_only: bool,
    numeric_sort: bool,
}

impl Default for NmOpts {
    fn default() -> Self {
        Self {
            print_file_name: false,
            externals_and_statics: false,
            format: NmFormat::Bsd,
            external_only: false,
            no_sort: false,
            reverse_sort: false,
            print_armap: false,
            radix: NumRadix::Hex,
            undefined_only: false,
            numeric_sort: false,
        }
    }
}

#[derive(Clone)]
struct NmEntry {
    name: Vec<u8>,
    sym_char: u8,
    value: u64,
    size: u64,
    is_undefined: bool,
    bind: u8,
    sym_type: u8,
    section_name: Vec<u8>,
}

fn classify_elf_symbol(obj: &ElfObject, sym: &ElfSymbol) -> (u8, bool, Vec<u8>) {
    let bind = sym.st_info >> 4;
    let stype = sym.st_info & 0xf;

    if sym.st_shndx == SHN_UNDEF {
        let ch = if bind == STB_WEAK {
            if stype == STT_OBJECT { b'v' } else { b'w' }
        } else {
            b'U'
        };
        return (ch, true, b"*UND*".to_vec());
    }

    if bind == STB_GNU_UNIQUE {
        let sec_name = obj
            .sections
            .get(sym.st_shndx as usize)
            .map(|s| s.name.clone())
            .unwrap_or_default();
        return (b'u', false, sec_name);
    }

    if bind == STB_WEAK {
        let ch = if stype == STT_OBJECT { b'V' } else { b'W' };
        let sec_name = obj
            .sections
            .get(sym.st_shndx as usize)
            .map(|s| s.name.clone())
            .unwrap_or_default();
        return (ch, false, sec_name);
    }

    let is_global = bind != STB_LOCAL;
    let apply_case = |upper: u8| -> u8 {
        if is_global { upper } else { upper.to_ascii_lowercase() }
    };

    if sym.st_shndx == SHN_ABS {
        return (apply_case(b'A'), false, b"*ABS*".to_vec());
    }
    if sym.st_shndx == SHN_COMMON {
        return (apply_case(b'C'), false, b"*COM*".to_vec());
    }

    let Some(sec) = obj.sections.get(sym.st_shndx as usize) else {
        return (b'?', false, Vec::new());
    };

    if stype == STT_GNU_IFUNC {
        return (b'i', false, sec.name.clone());
    }

    let ch = if sec.sh_type == SHT_NOBITS && (sec.sh_flags & SHF_ALLOC) != 0 {
        apply_case(b'B')
    } else if (sec.sh_flags & SHF_EXECINSTR) != 0 {
        apply_case(b'T')
    } else if (sec.sh_flags & SHF_ALLOC) != 0 {
        if (sec.sh_flags & SHF_WRITE) != 0 {
            apply_case(b'D')
        } else {
            apply_case(b'R')
        }
    } else if sec.name.starts_with(b".debug")
        || sec.name.starts_with(b".zdebug")
        || sec.name.starts_with(b".line")
        || sec.name.starts_with(b".stab")
    {
        b'N'
    } else {
        b'n'
    };

    (ch, false, sec.name.clone())
}

fn nm_radix_width(class: ElfClass, radix: NumRadix) -> usize {
    match (class, radix) {
        (ElfClass::Elf32, NumRadix::Hex) => 8,
        (ElfClass::Elf32, NumRadix::Oct) => 11,
        (ElfClass::Elf32, NumRadix::Dec) => 10,
        (ElfClass::Elf64, NumRadix::Hex) => 16,
        (ElfClass::Elf64, NumRadix::Oct) => 22,
        (ElfClass::Elf64, NumRadix::Dec) => 20,
    }
}

fn sysv_bind_str(bind: u8) -> &'static [u8] {
    match bind {
        STB_LOCAL => b"LOCAL",
        STB_GLOBAL => b"GLOBAL",
        STB_WEAK => b"WEAK",
        STB_GNU_UNIQUE => b"UNIQUE",
        _ => b"UNKNOWN",
    }
}

fn sysv_type_str(stype: u8) -> &'static [u8] {
    match stype {
        0 => b"NOTYPE",
        1 => b"OBJECT",
        2 => b"FUNC",
        3 => b"SECTION",
        4 => b"FILE",
        5 => b"COMMON",
        6 => b"TLS",
        10 => b"IFUNC",
        _ => b"UNKNOWN",
    }
}

fn format_nm_object(
    data: &[u8],
    file_label: &[u8],
    member_label: Option<&[u8]>,
    show_header: bool,
    opts: &NmOpts,
    out: &mut Vec<u8>,
    stderr_msgs: &mut Vec<u8>,
    program_name: &[u8],
) -> bool {
    let Some(obj) = parse_elf(data) else {
        let mut msg = file_label.to_vec();
        if let Some(mem) = member_label {
            msg.push(b':');
            msg.extend_from_slice(mem);
        }
        msg.extend_from_slice(b": file format not recognized");
        stderr_msgs.extend_from_slice(&format_error(program_name, None, &msg));
        return false;
    };

    let symtab_idx = obj
        .sections
        .iter()
        .position(|s| s.sh_type == SHT_SYMTAB)
        .or_else(|| obj.sections.iter().position(|s| s.sh_type == SHT_DYNSYM));

    let Some(sym_idx) = symtab_idx else {
        let mut msg = file_label.to_vec();
        if let Some(mem) = member_label {
            msg.push(b':');
            msg.extend_from_slice(mem);
        }
        msg.extend_from_slice(b": no symbols");
        stderr_msgs.extend_from_slice(&format_error(program_name, None, &msg));
        return true;
    };

    let Some(syms) = parse_elf_symbols(data, &obj, sym_idx) else {
        let mut msg = file_label.to_vec();
        msg.extend_from_slice(b": malformed symbol table");
        stderr_msgs.extend_from_slice(&format_error(program_name, None, &msg));
        return false;
    };

    let mut entries: Vec<NmEntry> = Vec::new();
    for sym in syms.into_iter().skip(1) {
        let bind = sym.st_info >> 4;
        let stype = sym.st_info & 0xf;
        if stype == STT_SECTION || stype == STT_FILE || sym.name.is_empty() {
            continue;
        }
        let (sym_char, is_undefined, section_name) = classify_elf_symbol(&obj, &sym);
        if opts.undefined_only && !is_undefined {
            continue;
        }
        if opts.external_only && bind == STB_LOCAL {
            continue;
        }
        if opts.externals_and_statics
            && bind != STB_GLOBAL
            && bind != STB_WEAK
            && bind != STB_GNU_UNIQUE
            && bind != STB_LOCAL
        {
            continue;
        }
        entries.push(NmEntry {
            name: sym.name,
            sym_char,
            value: sym.st_value,
            size: sym.st_size,
            is_undefined,
            bind,
            sym_type: stype,
            section_name,
        });
    }

    if entries.is_empty() {
        let mut msg = file_label.to_vec();
        if let Some(mem) = member_label {
            msg.push(b':');
            msg.extend_from_slice(mem);
        }
        msg.extend_from_slice(b": no symbols");
        stderr_msgs.extend_from_slice(&format_error(program_name, None, &msg));
        return true;
    }

    if !opts.no_sort {
        entries.sort_by(|a, b| {
            let ord = if opts.numeric_sort {
                a.value.cmp(&b.value).then_with(|| a.name.cmp(&b.name))
            } else {
                a.name.cmp(&b.name).then_with(|| a.value.cmp(&b.value))
            };
            if opts.reverse_sort {
                ord.reverse()
            } else {
                ord
            }
        });
    } else if opts.reverse_sort {
        entries.reverse();
    }

    if show_header && !opts.print_file_name && opts.format != NmFormat::Posix {
        out.push(b'\n');
        out.extend_from_slice(member_label.unwrap_or(file_label));
        out.extend_from_slice(b":\n");
    }

    if opts.format == NmFormat::Sysv {
        out.extend_from_slice(b"\n\nSymbols from ");
        out.extend_from_slice(file_label);
        if let Some(mem) = member_label {
            out.push(b'[');
            out.extend_from_slice(mem);
            out.push(b']');
        }
        out.extend_from_slice(b":\n\n");
        out.extend_from_slice(
            b"Name                  Value           Class        Type         Size             Line  Section\n\n",
        );
    }

    let addr_width = nm_radix_width(obj.header.class, opts.radix);

    for e in &entries {
        if opts.print_file_name {
            match opts.format {
                NmFormat::Posix => {
                    out.extend_from_slice(file_label);
                    if let Some(mem) = member_label {
                        out.push(b'[');
                        out.extend_from_slice(mem);
                        out.push(b']');
                    }
                    out.extend_from_slice(b": ");
                }
                _ => {
                    out.extend_from_slice(file_label);
                    out.push(b':');
                    if let Some(mem) = member_label {
                        out.extend_from_slice(mem);
                        out.push(b':');
                    }
                }
            }
        }

        match opts.format {
            NmFormat::Bsd => {
                if e.is_undefined {
                    for _ in 0..addr_width {
                        out.push(b' ');
                    }
                } else {
                    push_u64_padded(out, e.value, opts.radix, addr_width, b'0');
                }
                out.push(b' ');
                out.push(e.sym_char);
                out.push(b' ');
                out.extend_from_slice(&e.name);
                out.push(b'\n');
            }
            NmFormat::Posix => {
                out.extend_from_slice(&e.name);
                out.push(b' ');
                out.push(e.sym_char);
                if !e.is_undefined {
                    out.push(b' ');
                    push_u64_padded(out, e.value, opts.radix, 0, b'0');
                    out.push(b' ');
                    push_u64_padded(out, e.size, opts.radix, 0, b'0');
                }
                out.push(b'\n');
            }
            NmFormat::Sysv => {
                out.extend_from_slice(&e.name);
                for _ in e.name.len()..20 {
                    out.push(b' ');
                }
                out.push(b'|');
                if e.is_undefined {
                    for _ in 0..addr_width {
                        out.push(b' ');
                    }
                } else {
                    push_u64_padded(out, e.value, opts.radix, addr_width, b'0');
                }
                out.push(b'|');
                out.push(b' ');
                out.push(b' ');
                out.push(e.sym_char);
                out.extend_from_slice(b"  |");
                let bstr = sysv_bind_str(e.bind);
                out.extend_from_slice(bstr);
                for _ in bstr.len()..7 {
                    out.push(b' ');
                }
                out.push(b'|');
                let tstr = sysv_type_str(e.sym_type);
                out.extend_from_slice(tstr);
                for _ in tstr.len()..8 {
                    out.push(b' ');
                }
                out.push(b'|');
                if e.is_undefined {
                    for _ in 0..addr_width {
                        out.push(b' ');
                    }
                } else {
                    push_u64_padded(out, e.size, opts.radix, addr_width, b'0');
                }
                out.extend_from_slice(b"|     |");
                out.extend_from_slice(&e.section_name);
                out.push(b'\n');
            }
        }
    }

    true
}

/// POSIX `nm` utility.
pub fn run_nm(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut opts = NmOpts::default();
    let mut files: Vec<&[u8]> = Vec::new();
    let mut i = 0usize;
    let mut saw_dashdash = false;

    while i < args.len() {
        let arg = args[i];
        i += 1;
        if saw_dashdash {
            files.push(arg);
            continue;
        }
        if arg == b"--" {
            saw_dashdash = true;
            continue;
        }
        if arg == b"--help" {
            let msg = b"Usage: nm [-APegnoprsuv] [-f format] [-t format] [file...]\n";
            return match write_stdout_checked(sys, program_name, msg, 1) {
                Ok(()) => 0,
                Err(rc) => rc,
            };
        }
        if arg == b"--version" {
            let msg = b"nm (rustbox) 1.0\n";
            return match write_stdout_checked(sys, program_name, msg, 1) {
                Ok(()) => 0,
                Err(rc) => rc,
            };
        }
        if arg.starts_with(b"-") && arg.len() > 1 {
            if arg.starts_with(b"--") {
                let msg = format!(
                    "unrecognized option '{}'",
                    alloc::string::String::from_utf8_lossy(arg)
                );
                emit_diag(sys, program_name, None, msg.as_bytes());
                return 1;
            }
            let mut j = 1usize;
            while j < arg.len() {
                match arg[j] {
                    b'A' | b'o' => opts.print_file_name = true,
                    b'P' => opts.format = NmFormat::Posix,
                    b'e' => opts.externals_and_statics = true,
                    b'g' => opts.external_only = true,
                    b'n' | b'v' => opts.numeric_sort = true,
                    b'p' => opts.no_sort = true,
                    b'r' => opts.reverse_sort = true,
                    b's' => opts.print_armap = true,
                    b'u' => opts.undefined_only = true,
                    b'x' => opts.radix = NumRadix::Hex,
                    b'f' => {
                        let val = if j + 1 < arg.len() {
                            &arg[j + 1..]
                        } else if i < args.len() {
                            let v = args[i];
                            i += 1;
                            v
                        } else {
                            emit_diag(sys, program_name, None, b"option requires an argument -- 'f'");
                            return 1;
                        };
                        match val {
                            b"bsd" | b"b" => opts.format = NmFormat::Bsd,
                            b"posix" | b"p" => opts.format = NmFormat::Posix,
                            b"sysv" | b"s" => opts.format = NmFormat::Sysv,
                            _ => {
                                emit_diag(sys, program_name, None, b"invalid output format");
                                return 1;
                            }
                        }
                        break;
                    }
                    b't' => {
                        let val = if j + 1 < arg.len() {
                            &arg[j + 1..]
                        } else if i < args.len() {
                            let v = args[i];
                            i += 1;
                            v
                        } else {
                            emit_diag(sys, program_name, None, b"option requires an argument -- 't'");
                            return 1;
                        };
                        match val {
                            b"x" => opts.radix = NumRadix::Hex,
                            b"o" => opts.radix = NumRadix::Oct,
                            b"d" => opts.radix = NumRadix::Dec,
                            _ => {
                                emit_diag(sys, program_name, None, b"invalid radix");
                                return 1;
                            }
                        }
                        break;
                    }
                    other => {
                        let msg = format!("invalid option -- '{}'", other as char);
                        emit_diag(sys, program_name, None, msg.as_bytes());
                        return 1;
                    }
                }
                j += 1;
            }
        } else {
            files.push(arg);
        }
    }

    // Fix inline `-fbsd` case cleanly if someone passed `-fbsd` (avoid the placeholder slice above)
    // Wait: let's make sure `-f` inline is parsed directly below by rechecking? No, let's fix `-f` right above!
    if files.is_empty() {
        files.push(b"a.out");
    }

    let multiple_files = files.len() > 1;
    let mut out = Vec::new();
    let mut err_out = Vec::new();
    let mut exit_code = 0i32;

    for &path in &files {
        let data = match sys.read_file(path) {
            Ok(d) => d,
            Err(errno) => {
                err_out.extend_from_slice(&format_error(program_name, Some(errno), path));
                exit_code = 1;
                continue;
            }
        };

        if data.get(0..8) == Some(AR_MAGIC.as_slice()) {
            match parse_ar_archive(&data) {
                Ok(ar) => {
                    if opts.print_armap && !ar.symtab.is_empty() {
                        out.extend_from_slice(b"\nArchive index:\n");
                        let mut off_to_name: BTreeMap<usize, &[u8]> = BTreeMap::new();
                        // Approximate lookup by scanning member data isn't needed if we match index order,
                        // or show symbol name in armap:
                        let _ = &mut off_to_name;
                        for ent in &ar.symtab {
                            out.extend_from_slice(&ent.name);
                            out.extend_from_slice(b" at offset ");
                            push_u64_decimal(&mut out, u64::from(ent.offset));
                            out.push(b'\n');
                        }
                    }
                    for m in &ar.members {
                        if !format_nm_object(
                            &m.data,
                            path,
                            Some(&m.name),
                            true,
                            &opts,
                            &mut out,
                            &mut err_out,
                            program_name,
                        ) {
                            exit_code = 1;
                        }
                    }
                }
                Err(msg) => {
                    let mut full = path.to_vec();
                    full.extend_from_slice(b": ");
                    full.extend_from_slice(msg);
                    err_out.extend_from_slice(&format_error(program_name, None, &full));
                    exit_code = 1;
                }
            }
        } else if !format_nm_object(
            &data,
            path,
            None,
            multiple_files,
            &opts,
            &mut out,
            &mut err_out,
            program_name,
        ) {
            exit_code = 1;
        }
    }

    if !err_out.is_empty() {
        emit_stderr(sys, &err_out);
    }
    if !out.is_empty() {
        if let Err(rc) = write_stdout_checked(sys, program_name, &out, 1) {
            return rc;
        }
    }
    exit_code
}

// ============================================================================
// 3. `strings` — find printable strings in files
// ============================================================================

fn is_string_byte(b: u8) -> bool {
    (0x20..=0x7e).contains(&b) || b == b'\t'
}

fn scan_strings_range(
    slice: &[u8],
    base_offset: usize,
    min_len: usize,
    offset_radix: Option<NumRadix>,
    out: &mut Vec<u8>,
) {
    let mut i = 0usize;
    while i < slice.len() {
        if is_string_byte(slice[i]) {
            let start = i;
            i += 1;
            while i < slice.len() && is_string_byte(slice[i]) {
                i += 1;
            }
            if i - start >= min_len {
                if let Some(radix) = offset_radix {
                    let off = (base_offset + start) as u64;
                    match radix {
                        NumRadix::Dec => push_u64_decimal(out, off),
                        NumRadix::Oct => push_u64_octal(out, off),
                        NumRadix::Hex => push_u64_hex(out, off),
                    }
                    out.push(b' ');
                }
                out.extend_from_slice(&slice[start..i]);
                out.push(b'\n');
            }
        } else {
            i += 1;
        }
    }
}

fn scan_strings_data(
    data: &[u8],
    scan_all: bool,
    min_len: usize,
    offset_radix: Option<NumRadix>,
    out: &mut Vec<u8>,
) {
    if !scan_all {
        if let Some(obj) = parse_elf(data) {
            if !obj.sections.is_empty() {
                for sec in &obj.sections {
                    if (sec.sh_flags & SHF_ALLOC) != 0 && sec.sh_type != SHT_NOBITS {
                        if let Some(bytes) = section_bytes(data, sec) {
                            let base = usize::try_from(sec.sh_offset).unwrap_or(0);
                            scan_strings_range(bytes, base, min_len, offset_radix, out);
                        }
                    }
                }
                return;
            }
        }
    }
    scan_strings_range(data, 0, min_len, offset_radix, out);
}

/// POSIX `strings` utility.
pub fn run_strings(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut scan_all = false;
    let mut min_len = 4usize;
    let mut offset_radix: Option<NumRadix> = None;
    let mut files: Vec<&[u8]> = Vec::new();
    let mut i = 0usize;
    let mut saw_dashdash = false;

    while i < args.len() {
        let arg = args[i];
        i += 1;
        if saw_dashdash {
            files.push(arg);
            continue;
        }
        if arg == b"--" {
            saw_dashdash = true;
            continue;
        }
        if arg == b"--help" {
            let msg = b"Usage: strings [-a] [-] [-n number] [-t format] [file...]\n";
            return match write_stdout_checked(sys, program_name, msg, 1) {
                Ok(()) => 0,
                Err(rc) => rc,
            };
        }
        if arg == b"--version" {
            let msg = b"strings (rustbox) 1.0\n";
            return match write_stdout_checked(sys, program_name, msg, 1) {
                Ok(()) => 0,
                Err(rc) => rc,
            };
        }
        if arg == b"-" {
            scan_all = true;
            continue;
        }
        if arg.starts_with(b"-") && arg.len() > 1 {
            if arg.starts_with(b"--") {
                let msg = format!(
                    "unrecognized option '{}'",
                    alloc::string::String::from_utf8_lossy(arg)
                );
                emit_diag(sys, program_name, None, msg.as_bytes());
                return 1;
            }
            // Obsolescent `-<number>` form.
            if arg[1..].iter().all(|b| b.is_ascii_digit()) {
                match parse_usize_ascii(&arg[1..]) {
                    Some(n) if n >= 1 => min_len = n,
                    _ => {
                        emit_diag(sys, program_name, None, b"invalid minimum string length");
                        return 1;
                    }
                }
                continue;
            }
            let mut j = 1usize;
            while j < arg.len() {
                match arg[j] {
                    b'a' => scan_all = true,
                    b'n' => {
                        let val = if j + 1 < arg.len() {
                            &arg[j + 1..]
                        } else if i < args.len() {
                            let v = args[i];
                            i += 1;
                            v
                        } else {
                            emit_diag(sys, program_name, None, b"option requires an argument -- 'n'");
                            return 1;
                        };
                        match parse_usize_ascii(val) {
                            Some(n) if n >= 1 => min_len = n,
                            _ => {
                                emit_diag(sys, program_name, None, b"invalid minimum string length");
                                return 1;
                            }
                        }
                        break;
                    }
                    b't' => {
                        let val = if j + 1 < arg.len() {
                            &arg[j + 1..]
                        } else if i < args.len() {
                            let v = args[i];
                            i += 1;
                            v
                        } else {
                            emit_diag(sys, program_name, None, b"option requires an argument -- 't'");
                            return 1;
                        };
                        offset_radix = match val {
                            b"d" => Some(NumRadix::Dec),
                            b"o" => Some(NumRadix::Oct),
                            b"x" => Some(NumRadix::Hex),
                            _ => {
                                emit_diag(sys, program_name, None, b"invalid radix");
                                return 1;
                            }
                        };
                        break;
                    }
                    other => {
                        let msg = format!("invalid option -- '{}'", other as char);
                        emit_diag(sys, program_name, None, msg.as_bytes());
                        return 1;
                    }
                }
                j += 1;
            }
        } else {
            files.push(arg);
        }
    }

    let mut out = Vec::new();
    let mut exit_code = 0i32;

    if files.is_empty() {
        match read_all_stdin(sys) {
            Ok(data) => {
                scan_strings_data(&data, true, min_len, offset_radix, &mut out);
            }
            Err(errno) => {
                emit_diag(sys, program_name, Some(errno), b"standard input");
                return 1;
            }
        }
    } else {
        for &path in &files {
            match sys.read_file(path) {
                Ok(data) => {
                    scan_strings_data(&data, scan_all, min_len, offset_radix, &mut out);
                }
                Err(errno) => {
                    emit_diag(sys, program_name, Some(errno), path);
                    exit_code = 1;
                }
            }
        }
    }

    if !out.is_empty() {
        if let Err(rc) = write_stdout_checked(sys, program_name, &out, 1) {
            return rc;
        }
    }
    exit_code
}

// ============================================================================
// 4. `strip` — discard symbols and debug sections from object files
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StripMode {
    All,
    Debug,
    DiscardLocals,
}

fn is_debug_section_name(name: &[u8]) -> bool {
    name.starts_with(b".debug")
        || name.starts_with(b".zdebug")
        || name.starts_with(b".line")
        || name.starts_with(b".stab")
}

fn align_up(val: usize, align: usize) -> Option<usize> {
    if align <= 1 {
        return Some(val);
    }
    let rem = val % align;
    if rem == 0 {
        Some(val)
    } else {
        val.checked_add(align - rem)
    }
}

fn write_elf_section_header(
    buf: &mut Vec<u8>,
    sec: &ElfSection,
    class: ElfClass,
    endian: ElfEndian,
) {
    let start = buf.len();
    match class {
        ElfClass::Elf32 => {
            buf.resize(start + 40, 0);
            let _ = write_u32(buf, start, sec.sh_name, endian);
            let _ = write_u32(buf, start + 4, sec.sh_type, endian);
            let _ = write_u32(buf, start + 8, sec.sh_flags as u32, endian);
            let _ = write_u32(buf, start + 12, sec.sh_addr as u32, endian);
            let _ = write_u32(buf, start + 16, sec.sh_offset as u32, endian);
            let _ = write_u32(buf, start + 20, sec.sh_size as u32, endian);
            let _ = write_u32(buf, start + 24, sec.sh_link, endian);
            let _ = write_u32(buf, start + 28, sec.sh_info, endian);
            let _ = write_u32(buf, start + 32, sec.sh_addralign as u32, endian);
            let _ = write_u32(buf, start + 36, sec.sh_entsize as u32, endian);
        }
        ElfClass::Elf64 => {
            buf.resize(start + 64, 0);
            let _ = write_u32(buf, start, sec.sh_name, endian);
            let _ = write_u32(buf, start + 4, sec.sh_type, endian);
            let _ = write_u64(buf, start + 8, sec.sh_flags, endian);
            let _ = write_u64(buf, start + 16, sec.sh_addr, endian);
            let _ = write_u64(buf, start + 24, sec.sh_offset, endian);
            let _ = write_u64(buf, start + 32, sec.sh_size, endian);
            let _ = write_u32(buf, start + 40, sec.sh_link, endian);
            let _ = write_u32(buf, start + 44, sec.sh_info, endian);
            let _ = write_u64(buf, start + 48, sec.sh_addralign, endian);
            let _ = write_u64(buf, start + 56, sec.sh_entsize, endian);
        }
    }
}

fn filter_local_symbols_in_symtab(
    data: &[u8],
    obj: &ElfObject,
    symtab_idx: usize,
) -> Option<Vec<u8>> {
    let symsec = obj.sections.get(symtab_idx)?;
    let symbytes = section_bytes(data, symsec)?;
    let default_entsize = match obj.header.class {
        ElfClass::Elf32 => 16usize,
        ElfClass::Elf64 => 24usize,
    };
    let entsize = if symsec.sh_entsize == 0 {
        default_entsize
    } else {
        usize::try_from(symsec.sh_entsize).ok()?
    };
    if entsize < default_entsize {
        return None;
    }

    let count = symbytes.len() / entsize;
    let mut new_symtab = Vec::new();
    for i in 0..count {
        let off = i.checked_mul(entsize)?;
        let entry = symbytes.get(off..off.checked_add(entsize)?)?;
        if i == 0 {
            new_symtab.extend_from_slice(entry);
            continue;
        }
        let st_info = match obj.header.class {
            ElfClass::Elf32 => *entry.get(12)?,
            ElfClass::Elf64 => *entry.get(4)?,
        };
        let bind = st_info >> 4;
        if bind != STB_LOCAL {
            new_symtab.extend_from_slice(entry);
        }
    }
    Some(new_symtab)
}

fn strip_elf_bytes(data: &[u8], mode: StripMode) -> Result<Vec<u8>, &'static [u8]> {
    let obj = parse_elf(data).ok_or(b"file format not recognized".as_slice())?;
    let class = obj.header.class;
    let endian = obj.header.endian;

    if obj.sections.is_empty() {
        return Ok(data.to_vec());
    }

    // Identify which sections to remove.
    let mut strip_flags = vec![false; obj.sections.len()];
    let mut symtab_strtabs = vec![false; obj.sections.len()];
    for sec in &obj.sections {
        if sec.sh_type == SHT_SYMTAB {
            if let Ok(link_idx) = usize::try_from(sec.sh_link) {
                if link_idx < symtab_strtabs.len() {
                    symtab_strtabs[link_idx] = true;
                }
            }
        }
    }

    for (idx, sec) in obj.sections.iter().enumerate() {
        if idx == 0 || sec.sh_type == SHT_NULL || idx == obj.header.e_shstrndx {
            continue;
        }
        if (sec.sh_flags & SHF_ALLOC) != 0 {
            continue;
        }
        let is_dbg = is_debug_section_name(&sec.name);
        match mode {
            StripMode::Debug | StripMode::DiscardLocals => {
                if is_dbg {
                    strip_flags[idx] = true;
                }
            }
            StripMode::All => {
                if is_dbg
                    || sec.sh_type == SHT_SYMTAB
                    || sec.sh_type == SHT_SYMTAB_SHNDX
                    || (sec.sh_type == SHT_STRTAB && (symtab_strtabs[idx] || sec.name == b".strtab"))
                {
                    strip_flags[idx] = true;
                }
            }
        }
    }

    // Also strip relocation sections targeting stripped sections (e.g. `.rela.debug_info`).
    for (idx, sec) in obj.sections.iter().enumerate() {
        if strip_flags[idx] || (sec.sh_flags & SHF_ALLOC) != 0 {
            continue;
        }
        if sec.sh_type == SHT_REL || sec.sh_type == SHT_RELA {
            if let Ok(target_idx) = usize::try_from(sec.sh_info) {
                if target_idx < strip_flags.len() && strip_flags[target_idx] {
                    strip_flags[idx] = true;
                }
            }
        }
    }

    // Build old->new section index mapping.
    let mut old_to_new: Vec<Option<u32>> = vec![None; obj.sections.len()];
    let mut kept_indices: Vec<usize> = Vec::new();
    for (idx, &stripped) in strip_flags.iter().enumerate() {
        if !stripped {
            let new_idx = u32::try_from(kept_indices.len())
                .map_err(|_| b"too many sections".as_slice())?;
            old_to_new[idx] = Some(new_idx);
            kept_indices.push(idx);
        }
    }

    // Determine minimum preserved file prefix so program headers & SHF_ALLOC segments never shift.
    let ehsize = usize::from(obj.header.e_ehsize).max(match class {
        ElfClass::Elf32 => 52,
        ElfClass::Elf64 => 64,
    });
    let mut preserved_end = ehsize;

    if obj.header.e_phnum > 0 && obj.header.e_phoff > 0 {
        let ph_end = usize::try_from(obj.header.e_phoff)
            .ok()
            .and_then(|o| {
                o.checked_add(
                    usize::from(obj.header.e_phentsize).checked_mul(usize::from(obj.header.e_phnum))?,
                )
            })
            .ok_or(b"invalid program header range".as_slice())?;
        preserved_end = preserved_end.max(ph_end);
    }

    for ph in &obj.prog_headers {
        let end = usize::try_from(ph.p_offset)
            .ok()
            .and_then(|o| usize::try_from(ph.p_filesz).ok().and_then(|s| o.checked_add(s)))
            .ok_or(b"invalid program segment range".as_slice())?;
        if end <= data.len() {
            preserved_end = preserved_end.max(end);
        }
    }

    for &idx in &kept_indices {
        let sec = &obj.sections[idx];
        if (sec.sh_flags & SHF_ALLOC) != 0 && sec.sh_type != SHT_NOBITS {
            let end = usize::try_from(sec.sh_offset)
                .ok()
                .and_then(|o| usize::try_from(sec.sh_size).ok().and_then(|s| o.checked_add(s)))
                .ok_or(b"invalid alloc section range".as_slice())?;
            if end > data.len() {
                return Err(b"truncated allocated section");
            }
            preserved_end = preserved_end.max(end);
        }
    }

    if preserved_end > data.len() {
        return Err(b"truncated ELF file");
    }

    let mut out = data[..preserved_end].to_vec();
    let mut new_sections: Vec<ElfSection> = Vec::with_capacity(kept_indices.len());

    // Prepare optional rewritten symtab payloads for `-x` (`DiscardLocals`).
    let mut rewritten_payloads: BTreeMap<usize, (Vec<u8>, u32)> = BTreeMap::new();
    if mode == StripMode::DiscardLocals {
        for &idx in &kept_indices {
            if obj.sections[idx].sh_type == SHT_SYMTAB {
                if let Some(filtered) = filter_local_symbols_in_symtab(data, &obj, idx) {
                    rewritten_payloads.insert(idx, (filtered, 1));
                }
            }
        }
    }

    for &old_idx in &kept_indices {
        let orig = &obj.sections[old_idx];
        let mut sec = orig.clone();

        // Remap sh_link and (for REL/RELA) sh_info.
        if sec.sh_link != 0 {
            sec.sh_link = usize::try_from(sec.sh_link)
                .ok()
                .and_then(|li| old_to_new.get(li).copied().flatten())
                .unwrap_or(0);
        }
        if sec.sh_type == SHT_REL || sec.sh_type == SHT_RELA {
            if sec.sh_info != 0 {
                sec.sh_info = usize::try_from(sec.sh_info)
                    .ok()
                    .and_then(|ii| old_to_new.get(ii).copied().flatten())
                    .unwrap_or(0);
            }
        }

        if old_idx == 0 || sec.sh_type == SHT_NULL {
            new_sections.push(sec);
            continue;
        }

        if let Some((payload, new_info)) = rewritten_payloads.get(&old_idx) {
            let align = usize::try_from(sec.sh_addralign)
                .ok()
                .unwrap_or(1)
                .clamp(1, 16);
            let aligned = align_up(out.len(), align).ok_or(b"ELF offset overflow".as_slice())?;
            out.resize(aligned, 0);
            sec.sh_offset = out.len() as u64;
            sec.sh_size = payload.len() as u64;
            sec.sh_info = *new_info;
            out.extend_from_slice(payload);
            new_sections.push(sec);
            continue;
        }

        if sec.sh_type == SHT_NOBITS {
            if (sec.sh_flags & SHF_ALLOC) == 0 {
                sec.sh_offset = out.len() as u64;
            }
            new_sections.push(sec);
            continue;
        }

        let orig_off = usize::try_from(sec.sh_offset).map_err(|_| b"offset overflow".as_slice())?;
        let orig_size = usize::try_from(sec.sh_size).map_err(|_| b"size overflow".as_slice())?;
        let orig_end = orig_off
            .checked_add(orig_size)
            .ok_or(b"section range overflow".as_slice())?;

        if (sec.sh_flags & SHF_ALLOC) != 0 || orig_end <= preserved_end {
            // Already preserved verbatim in `out[..preserved_end]`.
            new_sections.push(sec);
        } else {
            let bytes = data
                .get(orig_off..orig_end)
                .ok_or(b"truncated ELF section".as_slice())?;
            let align = usize::try_from(sec.sh_addralign)
                .ok()
                .unwrap_or(1)
                .clamp(1, 16);
            let aligned = align_up(out.len(), align).ok_or(b"ELF offset overflow".as_slice())?;
            out.resize(aligned, 0);
            sec.sh_offset = out.len() as u64;
            out.extend_from_slice(bytes);
            new_sections.push(sec);
        }
    }

    let sh_align = match class {
        ElfClass::Elf32 => 4,
        ElfClass::Elf64 => 8,
    };
    let shoff_usize = align_up(out.len(), sh_align).ok_or(b"ELF offset overflow".as_slice())?;
    out.resize(shoff_usize, 0);

    for sec in &new_sections {
        write_elf_section_header(&mut out, sec, class, endian);
    }

    let new_shnum_u16 = u16::try_from(new_sections.len())
        .map_err(|_| b"too many sections for ELF header".as_slice())?;
    let new_shstrndx_u16 = if obj.header.e_shstrndx < old_to_new.len() {
        old_to_new[obj.header.e_shstrndx]
            .and_then(|v| u16::try_from(v).ok())
            .unwrap_or(0)
    } else {
        0
    };

    match class {
        ElfClass::Elf32 => {
            let shoff_u32 = u32::try_from(shoff_usize).map_err(|_| b"ELF32 offset overflow".as_slice())?;
            write_u32(&mut out, 32, shoff_u32, endian);
            write_u16(&mut out, 46, 40, endian);
            write_u16(&mut out, 48, new_shnum_u16, endian);
            write_u16(&mut out, 50, new_shstrndx_u16, endian);
        }
        ElfClass::Elf64 => {
            write_u64(&mut out, 40, shoff_usize as u64, endian);
            write_u16(&mut out, 58, 64, endian);
            write_u16(&mut out, 60, new_shnum_u16, endian);
            write_u16(&mut out, 62, new_shstrndx_u16, endian);
        }
    }

    Ok(out)
}

/// POSIX `strip` utility.
pub fn run_strip(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut mode = StripMode::All;
    let mut outfile: Option<&[u8]> = None;
    let mut preserve_dates = false;
    let mut files: Vec<&[u8]> = Vec::new();
    let mut i = 0usize;
    let mut saw_dashdash = false;

    while i < args.len() {
        let arg = args[i];
        i += 1;
        if saw_dashdash {
            files.push(arg);
            continue;
        }
        if arg == b"--" {
            saw_dashdash = true;
            continue;
        }
        if arg == b"--help" {
            let msg = b"Usage: strip [-g|-d] [-s] [-x] [-o outfile] [-p] file...\n";
            return match write_stdout_checked(sys, program_name, msg, 1) {
                Ok(()) => 0,
                Err(rc) => rc,
            };
        }
        if arg == b"--version" {
            let msg = b"strip (rustbox) 1.0\n";
            return match write_stdout_checked(sys, program_name, msg, 1) {
                Ok(()) => 0,
                Err(rc) => rc,
            };
        }
        if arg.starts_with(b"-") && arg.len() > 1 {
            if arg.starts_with(b"--") {
                let msg = format!(
                    "unrecognized option '{}'",
                    alloc::string::String::from_utf8_lossy(arg)
                );
                emit_diag(sys, program_name, None, msg.as_bytes());
                return 1;
            }
            let mut j = 1usize;
            while j < arg.len() {
                match arg[j] {
                    b'g' | b'd' => mode = StripMode::Debug,
                    b's' => mode = StripMode::All,
                    b'x' => mode = StripMode::DiscardLocals,
                    b'p' => preserve_dates = true,
                    b'o' => {
                        let val = if j + 1 < arg.len() {
                            &arg[j + 1..]
                        } else if i < args.len() {
                            let v = args[i];
                            i += 1;
                            v
                        } else {
                            emit_diag(sys, program_name, None, b"option requires an argument -- 'o'");
                            return 1;
                        };
                        outfile = Some(val);
                        break;
                    }
                    other => {
                        let msg = format!("invalid option -- '{}'", other as char);
                        emit_diag(sys, program_name, None, msg.as_bytes());
                        return 1;
                    }
                }
                j += 1;
            }
        } else {
            files.push(arg);
        }
    }

    if files.is_empty() {
        emit_diag(sys, program_name, None, b"missing file operand");
        return 1;
    }
    if outfile.is_some() && files.len() > 1 {
        emit_diag(
            sys,
            program_name,
            None,
            b"-o cannot be used with multiple input files",
        );
        return 1;
    }

    let mut exit_code = 0i32;

    for &path in &files {
        let data = match sys.read_file(path) {
            Ok(d) => d,
            Err(errno) => {
                emit_diag(sys, program_name, Some(errno), path);
                exit_code = 1;
                continue;
            }
        };
        let orig_stat = sys.stat(path, true).ok();
        let file_mode = orig_stat
            .map(|s| s.mode & 0o7777)
            .filter(|&m| m != 0)
            .unwrap_or(0o644);

        let stripped = if data.get(0..8) == Some(AR_MAGIC.as_slice()) {
            match parse_ar_archive(&data) {
                Ok(mut ar) => {
                    let mut failed = false;
                    for m in &mut ar.members {
                        if is_elf_magic(&m.data) {
                            match strip_elf_bytes(&m.data, mode) {
                                Ok(new_m) => m.data = new_m,
                                Err(msg) => {
                                    emit_diag(sys, program_name, None, msg);
                                    failed = true;
                                    break;
                                }
                            }
                        }
                    }
                    if failed {
                        exit_code = 1;
                        continue;
                    }
                    match build_ar_archive(&ar.members, mode != StripMode::All) {
                        Ok(out) => out,
                        Err(msg) => {
                            emit_diag(sys, program_name, None, msg);
                            exit_code = 1;
                            continue;
                        }
                    }
                }
                Err(msg) => {
                    emit_diag(sys, program_name, None, msg);
                    exit_code = 1;
                    continue;
                }
            }
        } else {
            match strip_elf_bytes(&data, mode) {
                Ok(out) => out,
                Err(msg) => {
                    let mut full = path.to_vec();
                    full.extend_from_slice(b": ");
                    full.extend_from_slice(msg);
                    emit_diag(sys, program_name, None, &full);
                    exit_code = 1;
                    continue;
                }
            }
        };

        let target = outfile.unwrap_or(path);
        if let Err(errno) = write_all_file_mode(sys, target, &stripped, file_mode, false) {
            emit_diag(sys, program_name, Some(errno), target);
            exit_code = 1;
            continue;
        }
        if preserve_dates {
            if let Some(st) = orig_stat {
                let times = [(st.atime_sec, st.atime_nsec), (st.mtime_sec, st.mtime_nsec)];
                let _ = sys.utimensat_path(None, Some(target), Some(times), false);
            }
        }
    }

    exit_code
}

// ============================================================================
// 5. `c17` — POSIX C17 compiler frontend
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
enum C17StreamItem<'a> {
    LibDir(&'a [u8]),
    Lib(&'a [u8]),
    Operand(&'a [u8]),
}

fn find_c_compiler(sys: &dyn Sys) -> Vec<u8> {
    let candidates: [&[u8]; 3] = [b"cc", b"gcc", b"clang"];
    if let Some(path_env) = sys.env_var(b"PATH") {
        for cand in candidates {
            for dir in path_env.split(|&b| b == b':') {
                if dir.is_empty() {
                    continue;
                }
                let mut full = Vec::with_capacity(dir.len() + 1 + cand.len());
                full.extend_from_slice(dir);
                if !dir.ends_with(b"/") {
                    full.push(b'/');
                }
                full.extend_from_slice(cand);
                if sys.access_exec(&full).is_ok() {
                    return full;
                }
            }
        }
    }
    b"cc".to_vec()
}

fn build_c_std_argv(
    compiler: &[u8],
    std_flag: &[u8],
    args: &[&[u8]],
) -> Result<Vec<Vec<u8>>, Vec<u8>> {
    let mut compile_only = false;
    let mut preprocess_only = false;
    let mut debug_info = false;
    let mut strip_syms = false;
    let mut shared_lib = false;
    let mut opt_level: Option<&[u8]> = None;
    let mut outfile: Option<&[u8]> = None;
    let mut b_mode: Option<&[u8]> = None;
    let mut include_dirs: Vec<&[u8]> = Vec::new();
    let mut defines: Vec<&[u8]> = Vec::new();
    let mut undefs: Vec<&[u8]> = Vec::new();
    let mut rpaths: Vec<&[u8]> = Vec::new();
    let mut stream: Vec<C17StreamItem<'_>> = Vec::new();

    let mut i = 0usize;
    let mut saw_dashdash = false;

    while i < args.len() {
        let arg = args[i];
        i += 1;
        if saw_dashdash {
            stream.push(C17StreamItem::Operand(arg));
            continue;
        }
        if arg == b"--" {
            saw_dashdash = true;
            continue;
        }
        if arg.starts_with(b"-") && arg.len() > 1 {
            if arg.starts_with(b"--") {
                return Err(format!(
                    "unrecognized option '{}'",
                    alloc::string::String::from_utf8_lossy(arg)
                )
                .into_bytes());
            }
            let opt = arg[1];
            let inline = if arg.len() > 2 { Some(&arg[2..]) } else { None };
            let take_arg = |idx: &mut usize| -> Result<&[u8], Vec<u8>> {
                if let Some(v) = inline {
                    Ok(v)
                } else if *idx < args.len() {
                    let v = args[*idx];
                    *idx += 1;
                    Ok(v)
                } else {
                    Err(format!("option requires an argument -- '{}'", opt as char).into_bytes())
                }
            };

            match opt {
                b'c' if inline.is_none() => compile_only = true,
                b'E' if inline.is_none() => preprocess_only = true,
                b'g' if inline.is_none() => debug_info = true,
                b's' if inline.is_none() => strip_syms = true,
                b'G' if inline.is_none() => shared_lib = true,
                b'D' => defines.push(take_arg(&mut i)?),
                b'U' => undefs.push(take_arg(&mut i)?),
                b'I' => include_dirs.push(take_arg(&mut i)?),
                b'L' => stream.push(C17StreamItem::LibDir(take_arg(&mut i)?)),
                b'l' => stream.push(C17StreamItem::Lib(take_arg(&mut i)?)),
                b'O' => opt_level = Some(take_arg(&mut i)?),
                b'o' => outfile = Some(take_arg(&mut i)?),
                b'B' => b_mode = Some(take_arg(&mut i)?),
                b'R' => rpaths.push(take_arg(&mut i)?),
                _ => {
                    return Err(format!(
                        "unrecognized option '{}'",
                        alloc::string::String::from_utf8_lossy(arg)
                    )
                    .into_bytes());
                }
            }
        } else {
            stream.push(C17StreamItem::Operand(arg));
        }
    }

    if !stream
        .iter()
        .any(|item| matches!(item, C17StreamItem::Operand(_)))
    {
        return Err(b"no input files".to_vec());
    }

    let mut argv: Vec<Vec<u8>> = Vec::new();
    argv.push(compiler.to_vec());
    argv.push(std_flag.to_vec());

    if preprocess_only {
        argv.push(b"-E".to_vec());
    } else if compile_only {
        argv.push(b"-c".to_vec());
    }
    if shared_lib {
        argv.push(b"-fPIC".to_vec());
        if !compile_only && !preprocess_only {
            argv.push(b"-shared".to_vec());
        }
    }
    if debug_info {
        argv.push(b"-g".to_vec());
    }
    if strip_syms && !compile_only && !preprocess_only {
        argv.push(b"-s".to_vec());
    }
    if let Some(level) = opt_level {
        let mut flag = Vec::with_capacity(2 + level.len());
        flag.extend_from_slice(b"-O");
        flag.extend_from_slice(level);
        argv.push(flag);
    }
    if let Some(out) = outfile {
        argv.push(b"-o".to_vec());
        argv.push(out.to_vec());
    }
    for dir in include_dirs {
        let mut flag = Vec::with_capacity(2 + dir.len());
        flag.extend_from_slice(b"-I");
        flag.extend_from_slice(dir);
        argv.push(flag);
    }
    // POSIX c17: -U always takes precedence over -D regardless of command-line order.
    for def in defines {
        let mut flag = Vec::with_capacity(2 + def.len());
        flag.extend_from_slice(b"-D");
        flag.extend_from_slice(def);
        argv.push(flag);
    }
    for undef in undefs {
        let mut flag = Vec::with_capacity(2 + undef.len());
        flag.extend_from_slice(b"-U");
        flag.extend_from_slice(undef);
        argv.push(flag);
    }
    if let Some(mode) = b_mode {
        if mode == b"dynamic" {
            argv.push(b"-Wl,-Bdynamic".to_vec());
        } else if mode == b"static" {
            argv.push(b"-Wl,-Bstatic".to_vec());
        }
    }
    for rpath in rpaths {
        let mut flag = Vec::with_capacity(11 + rpath.len());
        flag.extend_from_slice(b"-Wl,-rpath,");
        flag.extend_from_slice(rpath);
        argv.push(flag);
    }
    for item in stream {
        match item {
            C17StreamItem::LibDir(d) => {
                let mut flag = Vec::with_capacity(2 + d.len());
                flag.extend_from_slice(b"-L");
                flag.extend_from_slice(d);
                argv.push(flag);
            }
            C17StreamItem::Lib(l) => {
                let mut flag = Vec::with_capacity(2 + l.len());
                flag.extend_from_slice(b"-l");
                flag.extend_from_slice(l);
                argv.push(flag);
            }
            C17StreamItem::Operand(op) => {
                argv.push(op.to_vec());
            }
        }
    }

    Ok(argv)
}

fn run_c_std(
    program_name: &[u8],
    args: &[&[u8]],
    sys: &mut dyn Sys,
    std_flag: &[u8],
    help_msg: &[u8],
    ver_msg: &[u8],
) -> i32 {
    for &arg in args {
        if arg == b"--" {
            break;
        }
        if arg == b"--help" {
            return match write_stdout_checked(sys, program_name, help_msg, 1) {
                Ok(()) => 0,
                Err(rc) => rc,
            };
        }
        if arg == b"--version" {
            return match write_stdout_checked(sys, program_name, ver_msg, 1) {
                Ok(()) => 0,
                Err(rc) => rc,
            };
        }
    }

    let compiler = find_c_compiler(sys);
    let argv_owned = match build_c_std_argv(&compiler, std_flag, args) {
        Ok(a) => a,
        Err(msg) => {
            emit_diag(sys, program_name, None, &msg);
            return 1;
        }
    };

    let argv_refs: Vec<&[u8]> = argv_owned.iter().map(|v| v.as_slice()).collect();
    match sys.fork_exec_stdio(&compiler, &argv_refs, None, None, true, true, None) {
        Ok((rc, out, err)) => {
            if !err.is_empty() {
                emit_stderr(sys, &err);
            }
            if !out.is_empty() {
                if let Err(wrc) = write_stdout_checked(sys, program_name, &out, 1) {
                    return wrc;
                }
            }
            rc
        }
        Err(errno) => {
            emit_diag(sys, program_name, Some(errno), &compiler);
            if errno == ENOENT { 127 } else { 126 }
        }
    }
}

/// POSIX `c17` compiler frontend utility.
pub fn run_c17(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_c_std(
        program_name,
        args,
        sys,
        b"-std=c17",
        b"Usage: c17 [-c] [-D name[=val]]... [-E] [-g] [-I dir]... [-L dir]... [-l lib]... [-O level] [-o outfile] [-s] [-U name]... operand...\n",
        b"c17 (rustbox) 1.0\n",
    )
}

/// POSIX `c99` compiler frontend utility.
pub fn run_c99(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_c_std(
        program_name,
        args,
        sys,
        b"-std=c99",
        b"Usage: c99 [-c] [-D name[=val]]... [-E] [-g] [-I dir]... [-L dir]... [-l lib]... [-O level] [-o outfile] [-s] [-U name]... operand...\n",
        b"c99 (rustbox) 1.0\n",
    )
}

// ============================================================================
// Unit tests (no_std + alloc only)
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    const SHT_PROGBITS: u32 = 1;
    use rustbox_sys::mock::MockSys;
    use rustbox_sys::{
        BlkZoneInfo, FileKind, FileStat, FloppyParam, NetlinkRoute, RtcDateTime, RtcWkalm,
        SchedUclampAttr, StatFsInfo, SyncMode, SyncStep, TermiosState, TimeoutOutcome, UtsName,
        WatchdogDevInfo,
    };

    struct BintoolsTestSys {
        mock: MockSys,
        next_fd: i32,
        fds: BTreeMap<i32, (Vec<u8>, Vec<u8>)>,
        utimens_calls: Vec<(Vec<u8>, Option<[(i64, i64); 2]>)>,
        exec_calls: Vec<(Vec<u8>, Vec<Vec<u8>>)>,
        exec_reply: Result<(i32, Vec<u8>, Vec<u8>), i32>,
    }

    impl Default for BintoolsTestSys {
        fn default() -> Self {
            Self {
                mock: MockSys::default(),
                next_fd: 100,
                fds: BTreeMap::new(),
                utimens_calls: Vec::new(),
                exec_calls: Vec::new(),
                exec_reply: Ok((0, Vec::new(), Vec::new())),
            }
        }
    }

    impl Sys for BintoolsTestSys {
        fn write_stdout(&mut self, data: &[u8]) -> Result<(), i32> { self.mock.write_stdout(data) }
        fn write_stderr(&mut self, data: &[u8]) -> Result<(), i32> { self.mock.write_stderr(data) }
        fn flush_stdout(&mut self) -> Result<(), i32> { self.mock.flush_stdout() }
        fn is_tty(&self, fd: i32) -> bool { self.mock.is_tty(fd) }
        fn tty_name(&self, fd: i32) -> Result<Vec<u8>, i32> { self.mock.tty_name(fd) }
        fn link(&mut self, o: &[u8], n: &[u8]) -> Result<(), i32> { self.mock.link(o, n) }
        fn unlink(&mut self, p: &[u8]) -> Result<(), i32> { self.mock.unlink(p) }
        fn read_file(&self, p: &[u8]) -> Result<Vec<u8>, i32> { self.mock.read_file(p) }
        fn geteuid(&self) -> u32 { self.mock.geteuid() }
        fn env_vars(&self) -> Vec<(Vec<u8>, Vec<u8>)> { self.mock.env_vars() }
        fn env_var(&self, n: &[u8]) -> Option<Vec<u8>> { self.mock.env_var(n) }
        fn uname(&self) -> Result<UtsName, i32> { self.mock.uname() }
        fn sethostname(&mut self, n: &[u8]) -> Result<(), i32> { self.mock.sethostname(n) }
        fn get_niceness(&self) -> Result<i32, i32> { self.mock.get_niceness() }
        fn set_niceness(&mut self, v: i32) -> Result<(), i32> { self.mock.set_niceness(v) }
        fn execvp(&mut self, f: &[u8], a: &[&[u8]]) -> i32 { self.mock.execvp(f, a) }
        fn nproc(&self, all: bool) -> usize { self.mock.nproc(all) }
        fn readlink(&self, p: &[u8]) -> Result<Vec<u8>, i32> { self.mock.readlink(p) }
        fn lstat_kind(&self, p: &[u8]) -> Result<FileKind, i32> { self.mock.lstat_kind(p) }
        fn getcwd(&self) -> Result<Vec<u8>, i32> { self.mock.getcwd() }
        fn nanosleep(&self, s: u64, n: u32) -> Result<(), i32> { self.mock.nanosleep(s, n) }
        fn sync_all(&mut self) { self.mock.sync_all() }
        fn sync_file(&mut self, p: &[u8], m: SyncMode) -> Result<(), (SyncStep, i32)> { self.mock.sync_file(p, m) }
        fn clock_realtime_sec(&self) -> Result<i64, i32> { self.mock.clock_realtime_sec() }
        fn process_exists(&self, pid: i32) -> bool { self.mock.process_exists(pid) }
        fn get_umask(&mut self) -> u32 { self.mock.get_umask() }
        fn mkfifo(&mut self, p: &[u8], m: u32) -> Result<(), i32> { self.mock.mkfifo(p, m) }
        fn mknod(&mut self, p: &[u8], k: u32, d: u64) -> Result<(), i32> { self.mock.mknod(p, k, d) }
        fn lchmod(&mut self, p: &[u8], m: u32) -> Result<(), i32> { self.mock.lchmod(p, m) }
        fn read_stdin(&mut self, b: &mut [u8]) -> Result<usize, i32> { self.mock.read_stdin(b) }
        fn stat(&self, p: &[u8], f: bool) -> Result<FileStat, i32> { self.mock.stat(p, f) }
        fn statfs_namelen(&self, p: &[u8]) -> Result<usize, i32> { self.mock.statfs_namelen(p) }
        fn getuid(&self) -> u32 { self.mock.getuid() }
        fn getgid(&self) -> u32 { self.mock.getgid() }
        fn getegid(&self) -> u32 { self.mock.getegid() }
        fn getgroups(&self) -> Result<Vec<u32>, i32> { self.mock.getgroups() }
        fn getrandom(&mut self, b: &mut [u8]) -> Result<(), i32> { self.mock.getrandom(b) }
        fn create_file_excl(&mut self, p: &[u8], m: u32) -> Result<(), i32> { self.mock.create_file_excl(p, m) }
        fn mkdir(&mut self, p: &[u8], m: u32) -> Result<(), i32> { self.mock.mkdir(p, m) }
        fn rmdir(&mut self, p: &[u8]) -> Result<(), i32> { self.mock.rmdir(p) }
        fn open_truncate_target(&mut self, p: &[u8], n: bool) -> Result<i32, i32> { self.mock.open_truncate_target(p, n) }
        fn fstat_fd(&self, fd: i32) -> Result<FileStat, i32> { self.mock.fstat_fd(fd) }
        fn lseek_end(&self, fd: i32) -> Result<i64, i32> { self.mock.lseek_end(fd) }
        fn ftruncate_fd(&mut self, fd: i32, s: i64) -> Result<(), i32> { self.mock.ftruncate_fd(fd, s) }
        fn close_fd(&mut self, fd: i32) -> Result<(), i32> {
            if let Some((path, buf)) = self.fds.remove(&fd) {
                self.mock.files.insert(path, buf);
            }
            Ok(())
        }
        fn execvp_with_env(&mut self, f: &[u8], a: &[&[u8]], e: &[(&[u8], &[u8])]) -> i32 { self.mock.execvp_with_env(f, a, e) }
        fn kill_signal(&mut self, p: i32, s: i32) -> Result<(), i32> { self.mock.kill_signal(p, s) }
        fn ignore_signal(&mut self, s: i32) { self.mock.ignore_signal(s) }
        fn open_file_read(&mut self, p: &[u8]) -> Result<i32, i32> { self.mock.open_file_read(p) }
        fn read_fd(&mut self, fd: i32, b: &mut [u8]) -> Result<usize, i32> { self.mock.read_fd(fd, b) }
        fn open_write_target(&mut self, p: &[u8], a: bool) -> Result<i32, i32> { self.mock.open_write_target(p, a) }
        fn write_fd(&mut self, fd: i32, data: &[u8]) -> Result<(), i32> {
            let Some((_, buf)) = self.fds.get_mut(&fd) else {
                return Err(9);
            };
            buf.extend_from_slice(data);
            Ok(())
        }
        fn utimensat_path(
            &mut self,
            _fd: Option<i32>,
            path: Option<&[u8]>,
            times: Option<[(i64, i64); 2]>,
            _no_deref: bool,
        ) -> Result<(), i32> {
            if let Some(p) = path {
                self.utimens_calls.push((p.to_vec(), times));
            }
            Ok(())
        }
        fn clock_realtime_timespec(&self) -> Result<(i64, i64), i32> { self.mock.clock_realtime_timespec() }
        fn clock_boottime_timespec(&self) -> Result<(i64, i64), i32> { self.mock.clock_boottime_timespec() }
        fn chroot_dir(&mut self, p: &[u8]) -> Result<(), i32> { self.mock.chroot_dir(p) }
        fn chdir(&mut self, p: &[u8]) -> Result<(), i32> { self.mock.chdir(p) }
        fn setuid(&mut self, u: u32) -> Result<(), i32> { self.mock.setuid(u) }
        fn setgid(&mut self, g: u32) -> Result<(), i32> { self.mock.setgid(g) }
        fn setgroups(&mut self, g: &[u32]) -> Result<(), i32> { self.mock.setgroups(g) }
        fn lseek_cur(&self, fd: i32) -> Result<i64, i32> { self.mock.lseek_cur(fd) }
        fn lseek_set(&self, fd: i32, o: i64) -> Result<i64, i32> { self.mock.lseek_set(fd, o) }
        fn stdout_is_append(&self) -> bool { self.mock.stdout_is_append() }
        fn run_with_timeout(&mut self, c: &[u8], a: &[&[u8]], t: Option<(u64, u32)>, k: Option<(u64, u32)>, ts: i32, fg: bool, vt: Option<&[u8]>, vk: Option<&[u8]>) -> TimeoutOutcome {
            self.mock.run_with_timeout(c, a, t, k, ts, fg, vt, vk)
        }
        fn linkat_follow(&mut self, o: &[u8], n: &[u8], f: bool) -> Result<(), i32> { self.mock.linkat_follow(o, n, f) }
        fn symlink(&mut self, t: &[u8], l: &[u8]) -> Result<(), i32> { self.mock.symlink(t, l) }
        fn rename_noreplace(&mut self, o: &[u8], n: &[u8], nr: bool) -> Result<(), i32> { self.mock.rename_noreplace(o, n, nr) }
        fn euidaccess(&self, p: &[u8], m: u32) -> Result<(), i32> { self.mock.euidaccess(p, m) }
        fn read_dir(&self, p: &[u8]) -> Result<Vec<(Vec<u8>, u8)>, i32> { self.mock.read_dir(p) }
        fn open_shred_write(&mut self, p: &[u8], f: bool) -> Result<i32, i32> { self.mock.open_shred_write(p, f) }
        fn open_dir_readonly(&mut self, p: &[u8]) -> Result<i32, i32> { self.mock.open_dir_readonly(p) }
        fn fsync_fd(&mut self, fd: i32, d: bool) -> Result<(), i32> { self.mock.fsync_fd(fd, d) }
        fn statfs_info(&self, p: &[u8]) -> Result<StatFsInfo, i32> { self.mock.statfs_info(p) }
        fn chmod_path(&mut self, p: &[u8], m: u32) -> Result<(), i32> { self.mock.chmod_path(p, m) }
        fn open_dd_output(&mut self, p: &[u8], c: bool, e: bool, t: bool, a: bool) -> Result<i32, i32> { self.mock.open_dd_output(p, c, e, t, a) }
        fn run_filter_pipe(&mut self, s: &[u8], f: &[u8], i: &[u8]) -> Result<i32, i32> { self.mock.run_filter_pipe(s, f, i) }
        fn chown_path(&mut self, p: &[u8], u: Option<u32>, g: Option<u32>, d: bool) -> Result<(), i32> { self.mock.chown_path(p, u, g, d) }
        fn open_nohup_out(&mut self, p: &[u8]) -> Result<i32, i32> { self.mock.open_nohup_out(p) }
        fn dup2_fd(&mut self, o: i32, n: i32) -> Result<(), i32> { self.mock.dup2_fd(o, n) }
        fn cpu_avx_support(&self) -> (bool, bool) { self.mock.cpu_avx_support() }
        fn rename_exchange(&mut self, o: &[u8], n: &[u8]) -> Result<(), i32> { self.mock.rename_exchange(o, n) }
        fn open_create_mode(&mut self, path: &[u8], mode: u32, trunc: bool, excl: bool) -> Result<i32, i32> {
            let _ = self.mock.open_create_mode(path, mode, trunc, excl)?;
            let fd = self.next_fd;
            self.next_fd += 1;
            self.fds.insert(fd, (path.to_vec(), Vec::new()));
            Ok(fd)
        }
        fn execvp_env_full(&mut self, f: &[u8], a: &[&[u8]], e: &[(&[u8], &[u8])], d: &[i32], i: &[i32], b: &[i32]) -> i32 {
            self.mock.execvp_env_full(f, a, e, d, i, b)
        }
        fn tcgetattr_fd(&self, fd: i32) -> Result<TermiosState, i32> { self.mock.tcgetattr_fd(fd) }
        fn tcsetattr_fd(&mut self, fd: i32, d: bool, s: &TermiosState) -> Result<(), i32> { self.mock.tcsetattr_fd(fd, d, s) }
        fn tiocgwinsz_fd(&self, fd: i32) -> Result<(u16, u16), i32> { self.mock.tiocgwinsz_fd(fd) }
        fn tiocswinsz_fd(&mut self, fd: i32, r: u16, c: u16) -> Result<(), i32> { self.mock.tiocswinsz_fd(fd, r, c) }
        fn fadvise_fd(&mut self, fd: i32, o: i64, l: i64, a: i32) -> Result<(), i32> { self.mock.fadvise_fd(fd, o, l, a) }
        fn reboot_cad(&mut self, h: bool) -> Result<(), i32> { self.mock.reboot_cad(h) }
        fn setpgid_self(&mut self, f: bool) -> Result<(), (&'static [u8], i32)> { self.mock.setpgid_self(f) }
        fn setsid_exec(&mut self, f: bool, w: bool, c: bool, fi: &[u8], a: &[&[u8]]) -> Result<i32, (&'static [u8], i32)> { self.mock.setsid_exec(f, w, c, fi, a) }
        fn open_file_rdwr(&mut self, p: &[u8]) -> Result<i32, i32> { self.mock.open_file_rdwr(p) }
        fn pread_fd(&mut self, fd: i32, b: &mut [u8], o: i64) -> Result<usize, i32> { self.mock.pread_fd(fd, b, o) }
        fn fchmod_fd(&mut self, fd: i32, m: u32) -> Result<(), i32> { self.mock.fchmod_fd(fd, m) }
        fn pivot_root_paths(&mut self, n: &[u8], p: &[u8]) -> Result<(), i32> { self.mock.pivot_root_paths(n, p) }
        fn blkpg_part(&mut self, fd: i32, op: i32, p: i32, s: i64, l: i64) -> Result<(), i32> { self.mock.blkpg_part(fd, op, p, s, l) }
        fn fsfreeze_fd(&mut self, fd: i32, f: bool) -> Result<(), i32> { self.mock.fsfreeze_fd(fd, f) }
        fn getpriority_who(&self, w: i32, wh: u32) -> Result<i32, i32> { self.mock.getpriority_who(w, wh) }
        fn setpriority_who(&mut self, w: i32, wh: u32, p: i32) -> Result<(), i32> { self.mock.setpriority_who(w, wh, p) }
        fn ioprio_get(&self, w: i32, wh: i32) -> Result<i32, i32> { self.mock.ioprio_get(w, wh) }
        fn ioprio_set(&mut self, w: i32, wh: i32, i: i32) -> Result<(), i32> { self.mock.ioprio_set(w, wh, i) }
        fn copy_file_range_fd(&mut self, fi: i32, oi: &mut i64, fo: i32, oo: &mut i64, l: usize) -> Result<usize, i32> { self.mock.copy_file_range_fd(fi, oi, fo, oo, l) }
        fn mount_move(&mut self, s: &[u8], t: &[u8]) -> Result<(), i32> { self.mock.mount_move(s, t) }
        fn umount_flags(&mut self, t: &[u8], f: i32) -> Result<(), i32> { self.mock.umount_flags(t, f) }
        fn cleanup_old_root_if_initramfs(&mut self, cfd: i32) -> Result<(), i32> { self.mock.cleanup_old_root_if_initramfs(cfd) }
        fn execv_direct(&mut self, f: &[u8], a: &[&[u8]]) -> i32 { self.mock.execv_direct(f, a) }
        fn access_exec(&self, p: &[u8]) -> Result<(), i32> { self.mock.access_exec(p) }
        fn raw_ioctl(&mut self, fd: i32, s: bool, rm: i32, bm: u64, bmi: u64) -> Result<(u64, u64), i32> { self.mock.raw_ioctl(fd, s, rm, bm, bmi) }
        fn floppy_get_prm(&self, fd: i32) -> Result<FloppyParam, i32> { self.mock.floppy_get_prm(fd) }
        fn floppy_format_beg_end(&mut self, fd: i32, b: bool) -> Result<(), i32> { self.mock.floppy_format_beg_end(fd, b) }
        fn floppy_format_track(&mut self, fd: i32, h: u32, t: u32) -> Result<(), i32> { self.mock.floppy_format_track(fd, h, t) }
        fn getpid(&self) -> i32 { self.mock.getpid() }
        fn sched_getaffinity_bytes(&self, p: i32, m: &mut [u8]) -> Result<usize, i32> { self.mock.sched_getaffinity_bytes(p, m) }
        fn sched_setaffinity_bytes(&mut self, p: i32, m: &[u8]) -> Result<(), i32> { self.mock.sched_setaffinity_bytes(p, m) }
        fn sched_getattr_pid(&self, p: i32) -> Result<SchedUclampAttr, i32> { self.mock.sched_getattr_pid(p) }
        fn sched_setattr_pid(&mut self, p: i32, a: &SchedUclampAttr) -> Result<(), i32> { self.mock.sched_setattr_pid(p, a) }
        fn pidfd_open_pid(&self, p: i32) -> Result<i32, i32> { self.mock.pidfd_open_pid(p) }
        fn fstatfs_type(&self, fd: i32) -> Result<u64, i32> { self.mock.fstatfs_type(fd) }
        fn pidfd_ns_ioctl(&self, p: i32, c: u64) -> Result<i32, i32> { self.mock.pidfd_ns_ioctl(p, c) }
        fn timerfd_open_monotonic(&mut self, s: i64, n: i64) -> Result<i32, (&'static [u8], i32)> { self.mock.timerfd_open_monotonic(s, n) }
        fn epoll_create_cloexec(&mut self) -> Result<i32, i32> { self.mock.epoll_create_cloexec() }
        fn epoll_add_in(&mut self, e: i32, f: i32, t: u64) -> Result<(), i32> { self.mock.epoll_add_in(e, f, t) }
        fn epoll_del_fd(&mut self, e: i32, f: i32) -> Result<(), i32> { self.mock.epoll_del_fd(e, f) }
        fn epoll_wait_one(&mut self, e: i32) -> Result<u64, i32> { self.mock.epoll_wait_one(e) }
        fn sysv_shmget(&mut self, k: i32, s: usize, f: i32) -> Result<i32, i32> { self.mock.sysv_shmget(k, s, f) }
        fn sysv_msgget(&mut self, k: i32, f: i32) -> Result<i32, i32> { self.mock.sysv_msgget(k, f) }
        fn sysv_semget(&mut self, k: i32, n: i32, f: i32) -> Result<i32, i32> { self.mock.sysv_semget(k, n, f) }
        fn posix_mq_create(&mut self, n: &[u8], m: u32) -> Result<(), i32> { self.mock.posix_mq_create(n, m) }
        fn swapoff_path(&mut self, p: &[u8]) -> Result<(), i32> { self.mock.swapoff_path(p) }
        fn fcntl_pipe_getsz(&self, fd: i32) -> Result<i32, i32> { self.mock.fcntl_pipe_getsz(fd) }
        fn fcntl_pipe_setsz(&mut self, fd: i32, s: i32) -> Result<i32, i32> { self.mock.fcntl_pipe_setsz(fd, s) }
        fn ioctl_fionread(&self, fd: i32) -> Result<i32, i32> { self.mock.ioctl_fionread(fd) }
        fn open_blkdiscard_fd(&mut self, p: &[u8], f: bool) -> Result<i32, i32> { self.mock.open_blkdiscard_fd(p, f) }
        fn blkdev_geometry(&self, fd: i32) -> Result<(u64, i32), (&'static [u8], i32)> { self.mock.blkdev_geometry(fd) }
        fn blkdev_discard_range(&mut self, fd: i32, a: u8, s: u64, l: u64) -> Result<(), i32> { self.mock.blkdev_discard_range(fd, a, s, l) }
        fn open_tunelp_fd(&mut self, p: &[u8]) -> Result<i32, i32> { self.mock.open_tunelp_fd(p) }
        fn ioctl_int_out(&self, fd: i32, r: u64, i: i32) -> Result<(i32, i32), i32> { self.mock.ioctl_int_out(fd, r, i) }
        fn ioctl_val(&mut self, fd: i32, r: u64, v: i64) -> Result<i32, i32> { self.mock.ioctl_val(fd, r, v) }
        fn faccessat_nofollow(&self, p: &[u8]) -> Result<(), i32> { self.mock.faccessat_nofollow(p) }
        fn acquire_pwd_lock(&mut self) -> Result<i32, i32> { self.mock.acquire_pwd_lock() }
        fn run_editor_wait(&mut self, e: &[u8], a: &[u8], f: &[u8]) -> Result<i32, i32> { self.mock.run_editor_wait(e, a, f) }
        fn run_pty_replay(&mut self, s: &[u8], c: Option<&[u8]>, e: bool, st: &[(u64, u32, Vec<u8>)]) -> Result<i32, (&'static [u8], i32)> { self.mock.run_pty_replay(s, c, e, st) }
        fn prctl_sched_core(&mut self, c: i32, p: i32, s: i32) -> Result<u64, i32> { self.mock.prctl_sched_core(c, p, s) }
        fn open_wr_only_existing(&mut self, p: &[u8]) -> Result<i32, i32> { self.mock.open_wr_only_existing(p) }
        fn open_tty_wr_nonblock(&mut self, p: &[u8]) -> Result<i32, i32> { self.mock.open_tty_wr_nonblock(p) }
        fn read_zcat_file(&mut self, p: &[u8]) -> Result<Vec<u8>, i32> { self.mock.read_zcat_file(p) }
        fn set_stdin_nonblock(&mut self, e: bool, r: Option<i32>) -> Result<i32, i32> { self.mock.set_stdin_nonblock(e, r) }
        fn blkpr_ioctl(&mut self, fd: i32, c: u8, k: u64, o: u64, p: u32, f: u32) -> Result<i32, i32> { self.mock.blkpr_ioctl(fd, c, k, o, p, f) }
        fn ldattach_run(&mut self, d: &[u8], l: i32, s: i32, b: u8, p: u8, st: u8, si: u32, ci: u32, i: Option<&[u8]>, ps: u32, g: u32, db: bool, pr: &[u8]) -> Result<(), (u8, i32)> {
            self.mock.ldattach_run(d, l, s, b, p, st, si, ci, i, ps, g, db, pr)
        }
        fn open_ro_flags(&mut self, p: &[u8], n: bool) -> Result<i32, i32> { self.mock.open_ro_flags(p, n) }
        fn blockdev_ioctl_typed(&mut self, fd: i32, i: u64, k: u8, v: i64, n: bool) -> Result<u64, i32> { self.mock.blockdev_ioctl_typed(fd, i, k, v, n) }
        fn blkdev_get_size_bytes(&self, fd: i32) -> Result<u64, i32> { self.mock.blkdev_get_size_bytes(fd) }
        fn open_flock_file(&mut self, p: &[u8], m: u8) -> Result<(i32, u8), i32> { self.mock.open_flock_file(p, m) }
        fn acquire_file_lock(&mut self, fd: i32, u: bool, o: i32, n: bool, s: i64, l: i64, t: Option<(i64, i64)>) -> Result<(), i32> { self.mock.acquire_file_lock(fd, u, o, n, s, l, t) }
        fn fork_exec_wait_flock(&mut self, c: Option<i32>, cm: &[u8], a: &[&[u8]], p: &[u8]) -> Result<i32, i32> { self.mock.fork_exec_wait_flock(c, cm, a, p) }
        fn page_size(&self) -> usize { self.mock.page_size() }
        fn open_fallocate_file(&mut self, p: &[u8], c: bool) -> Result<i32, i32> { self.mock.open_fallocate_file(p, c) }
        fn fallocate_fd(&mut self, fd: i32, m: i32, o: i64, l: i64, p: bool) -> Result<(), i32> { self.mock.fallocate_fd(fd, m, o, l, p) }
        fn lseek_whence(&self, fd: i32, o: i64, w: i32) -> Result<i64, i32> { self.mock.lseek_whence(fd, o, w) }
        fn cachestat_fd(&self, fd: i32) -> Result<[u64; 5], i32> { self.mock.cachestat_fd(fd) }
        fn mincore_resident_pages(&self, fd: i32, fs: u64, ps: usize) -> Result<u64, (u8, i32)> { self.mock.mincore_resident_pages(fd, fs, ps) }
        fn sched_get_prio_range(&self, p: i32) -> Result<(i32, i32), i32> { self.mock.sched_get_prio_range(p) }
        fn sched_getscheduler_pid(&self, p: i32) -> Result<(i32, i32), (u8, i32)> { self.mock.sched_getscheduler_pid(p) }
        fn sched_setscheduler_pid(&mut self, p: i32, po: i32, pr: i32) -> Result<(), i32> { self.mock.sched_setscheduler_pid(p, po, pr) }
        fn open_rfkill(&mut self, r: bool, n: bool) -> Result<i32, (u8, i32)> { self.mock.open_rfkill(r, n) }
        fn personality_syscall(&mut self, p: u64) -> Result<i32, i32> { self.mock.personality_syscall(p) }
        fn open_blkzone_dev(&mut self, p: &[u8], w: bool, e: bool) -> Result<i32, i32> { self.mock.open_blkzone_dev(p, w, e) }
        fn blkzone_report_ioctl(&self, fd: i32, s: u64, n: u32) -> Result<Vec<BlkZoneInfo>, i32> { self.mock.blkzone_report_ioctl(fd, s, n) }
        fn blkzone_range_ioctl(&mut self, fd: i32, o: u8, s: u64, n: u64) -> Result<(), i32> { self.mock.blkzone_range_ioctl(fd, o, s, n) }
        fn sysv_ipc_rmid(&mut self, k: u8, i: i32) -> Result<(), i32> { self.mock.sysv_ipc_rmid(k, i) }
        fn sysv_ipc_maxid(&self, k: u8) -> Result<i32, i32> { self.mock.sysv_ipc_maxid(k) }
        fn sysv_ipc_stat_id(&self, k: u8, i: i32) -> Result<(i32, i32), i32> { self.mock.sysv_ipc_stat_id(k, i) }
        fn posix_ipc_unlink(&mut self, k: u8, n: &[u8]) -> Result<(), i32> { self.mock.posix_ipc_unlink(k, n) }
        fn fitrim_ioctl(&mut self, fd: i32, s: u64, l: u64, m: u64) -> Result<u64, i32> { self.mock.fitrim_ioctl(fd, s, l, m) }
        fn prlimit64_call(&mut self, p: i32, r: i32, nl: Option<(u64, u64)>) -> Result<(u64, u64), i32> { self.mock.prlimit64_call(p, r, nl) }
        fn rtc_read_time(&self, fd: i32) -> Result<RtcDateTime, i32> { self.mock.rtc_read_time(fd) }
        fn rtc_wkalm_rd(&self, fd: i32) -> Result<RtcWkalm, i32> { self.mock.rtc_wkalm_rd(fd) }
        fn rtc_wkalm_set(&mut self, fd: i32, e: bool, dt: &RtcDateTime) -> Result<(), i32> { self.mock.rtc_wkalm_set(fd, e, dt) }
        fn rtc_alarm_set(&mut self, fd: i32, dt: &RtcDateTime, a: bool) -> Result<(), i32> { self.mock.rtc_alarm_set(fd, dt, a) }
        fn wdctl_read_info(&self, fd: i32) -> Result<WatchdogDevInfo, (&'static [u8], i32)> { self.mock.wdctl_read_info(fd) }
        fn wdctl_set_timeout(&mut self, fd: i32, t: i32) -> Result<i32, i32> { self.mock.wdctl_set_timeout(fd, t) }
        fn wdctl_set_pretimeout(&mut self, fd: i32, p: i32) -> Result<i32, i32> { self.mock.wdctl_set_pretimeout(fd, p) }
        fn wdctl_set_options(&mut self, fd: i32, f: i32) -> Result<(), i32> { self.mock.wdctl_set_options(fd, f) }
        fn wdctl_keepalive(&mut self, fd: i32) -> Result<(), i32> { self.mock.wdctl_keepalive(fd) }
        fn kill_sigqueue(&mut self, p: i32, s: i32, v: i32) -> Result<(), i32> { self.mock.kill_sigqueue(p, s, v) }
        fn pidfd_send_sig(&mut self, pf: i32, s: i32, v: Option<i32>) -> Result<(), i32> { self.mock.pidfd_send_sig(pf, s, v) }
        fn enosys_environ_addr(&self) -> u64 { self.mock.enosys_environ_addr() }
        fn enosys_exec(&mut self, b: &[u8], f: &[u8], a: &[&[u8]]) -> (u8, i32) { self.mock.enosys_exec(b, f, a) }
        fn sysv_ipc_ctl_buf(&self, k: u8, i: i32, c: i32) -> Result<(i32, [u8; 256]), i32> { self.mock.sysv_ipc_ctl_buf(k, i, c) }
        fn clock_gettime_id(&self, c: i32) -> Result<(i64, i64), i32> { self.mock.clock_gettime_id(c) }
        fn clock_getres_id(&self, c: i32) -> Result<(i64, i64), i32> { self.mock.clock_getres_id(c) }
        fn unix_stream_call_uuidd(&mut self, s: &[u8], r: &[u8], m: usize) -> Result<Vec<u8>, (&'static [u8], i32)> { self.mock.unix_stream_call_uuidd(s, r, m) }
        fn tioclinux_ioctl(&mut self, fd: i32, a: &mut [u8]) -> Result<i32, i32> { self.mock.tioclinux_ioctl(fd, a) }
        fn klogctl_call(&mut self, s: i32, l: i32) -> Result<i32, i32> { self.mock.klogctl_call(s, l) }
        fn unix_socket_connect(&mut self, s: &[u8], m: u8) -> Result<i32, i32> { self.mock.unix_socket_connect(s, m) }
        fn setns_fd(&mut self, fd: i32, n: i32) -> Result<(), i32> { self.mock.setns_fd(fd, n) }
        fn fchdir_fd(&mut self, fd: i32) -> Result<(), i32> { self.mock.fchdir_fd(fd) }
        fn fork_exec_wait_ns(&mut self, f: &[u8], a: &[&[u8]], e: Option<&[(&[u8], &[u8])]>) -> Result<i32, (u8, i32)> { self.mock.fork_exec_wait_ns(f, a, e) }
        fn prctl_op(&mut self, o: i32, a2: u64, a3: u64, a4: u64, a5: u64) -> Result<i32, i32> { self.mock.prctl_op(o, a2, a3, a4, a5) }
        fn prctl_get_pdeathsig(&self) -> Result<i32, i32> { self.mock.prctl_get_pdeathsig() }
        fn getresuid_ids(&self) -> Result<(u32, u32, u32), i32> { self.mock.getresuid_ids() }
        fn getresgid_ids(&self) -> Result<(u32, u32, u32), i32> { self.mock.getresgid_ids() }
        fn setresuid_ids(&mut self, r: u32, e: u32, s: u32) -> Result<(), i32> { self.mock.setresuid_ids(r, e, s) }
        fn setresgid_ids(&mut self, r: u32, e: u32, s: u32) -> Result<(), i32> { self.mock.setresgid_ids(r, e, s) }
        fn capget_v3(&self, p: i32) -> Result<[(u32, u32, u32); 2], i32> { self.mock.capget_v3(p) }
        fn capset_v3(&mut self, d: [(u32, u32, u32); 2]) -> Result<(), i32> { self.mock.capset_v3(d) }
        fn mount_fs(&mut self, s: Option<&[u8]>, t: &[u8], f: Option<&[u8]>, fl: u64, d: Option<&[u8]>) -> Result<(), i32> { self.mock.mount_fs(s, t, f, fl, d) }
        fn klogctl_read_buf(&mut self, s: i32, b: &mut [u8]) -> Result<usize, i32> { self.mock.klogctl_read_buf(s, b) }
        fn swapon_path(&mut self, p: &[u8], s: i32) -> Result<(), i32> { self.mock.swapon_path(p, s) }
        fn unshare_flags(&mut self, f: i32) -> Result<(), i32> { self.mock.unshare_flags(f) }
        fn run_pty_script(&mut self, s: &[u8], c: Option<&[u8]>, e: Option<&[&[u8]]>, ec: bool, o: Option<i32>, m: Option<u64>, fl: bool) -> Result<(i32, bool), (&'static [u8], i32)> {
            self.mock.run_pty_script(s, c, e, ec, o, m, fl)
        }
        fn xattr_list(&self, p: &[u8], f: bool) -> Result<Vec<Vec<u8>>, i32> { self.mock.xattr_list(p, f) }
        fn xattr_get(&self, p: &[u8], n: &[u8], f: bool) -> Result<Vec<u8>, i32> { self.mock.xattr_get(p, n, f) }
        fn xattr_set(&mut self, p: &[u8], n: &[u8], v: &[u8], fl: i32, f: bool) -> Result<(), i32> { self.mock.xattr_set(p, n, v, fl, f) }
        fn xattr_remove(&mut self, p: &[u8], n: &[u8], f: bool) -> Result<(), i32> { self.mock.xattr_remove(p, n, f) }
        fn netlink_dump_routes(&self, f: u8) -> Result<Vec<NetlinkRoute>, i32> { self.mock.netlink_dump_routes(f) }
        fn fork_exec_capture(&mut self, f: &[u8], a: &[&[u8]], e: &[(&[u8], &[u8])], cs: bool, ss: bool) -> Result<(i32, Vec<u8>), i32> {
            self.mock.fork_exec_capture(f, a, e, cs, ss)
        }
        fn fork_exec_stdio(
            &mut self,
            file: &[u8],
            argv: &[&[u8]],
            _env_exact: Option<&[(&[u8], &[u8])]>,
            _stdin_data: Option<&[u8]>,
            _capture_stdout: bool,
            _capture_stderr: bool,
            _cwd: Option<&[u8]>,
        ) -> Result<(i32, Vec<u8>, Vec<u8>), i32> {
            self.exec_calls.push((
                file.to_vec(),
                argv.iter().map(|a| a.to_vec()).collect(),
            ));
            self.exec_reply.clone()
        }
    }

    fn push_elf64_shdr(
        out: &mut Vec<u8>,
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
    ) {
        out.extend_from_slice(&sh_name.to_le_bytes());
        out.extend_from_slice(&sh_type.to_le_bytes());
        out.extend_from_slice(&sh_flags.to_le_bytes());
        out.extend_from_slice(&sh_addr.to_le_bytes());
        out.extend_from_slice(&sh_offset.to_le_bytes());
        out.extend_from_slice(&sh_size.to_le_bytes());
        out.extend_from_slice(&sh_link.to_le_bytes());
        out.extend_from_slice(&sh_info.to_le_bytes());
        out.extend_from_slice(&sh_addralign.to_le_bytes());
        out.extend_from_slice(&sh_entsize.to_le_bytes());
    }

    fn push_elf64_sym(
        out: &mut Vec<u8>,
        st_name: u32,
        bind: u8,
        stype: u8,
        st_shndx: u16,
        st_value: u64,
        st_size: u64,
    ) {
        out.extend_from_slice(&st_name.to_le_bytes());
        out.push((bind << 4) | (stype & 0xf));
        out.push(0);
        out.extend_from_slice(&st_shndx.to_le_bytes());
        out.extend_from_slice(&st_value.to_le_bytes());
        out.extend_from_slice(&st_size.to_le_bytes());
    }

    /// Build a synthetic ELF64 LE relocatable object with:
    /// 0: NULL
    /// 1: .text (SHF_ALLOC | SHF_EXECINSTR)
    /// 2: .rodata (SHF_ALLOC, contains "hello world\0" + "secret_key_123\0")
    /// 3: .data (SHF_ALLOC | SHF_WRITE)
    /// 4: .bss (SHT_NOBITS, SHF_ALLOC | SHF_WRITE)
    /// 5: .debug_info (non-alloc, contains "debug_only_str\0")
    /// 6: .symtab (SHT_SYMTAB, sh_link = 7)
    /// 7: .strtab (SHT_STRTAB)
    /// 8: .shstrtab (SHT_STRTAB, e_shstrndx = 8)
    fn make_synthetic_elf64(func_name: &str) -> Vec<u8> {
        let mut img = vec![0u8; 64];
        img[0..4].copy_from_slice(ELF_MAGIC);
        img[4] = ELFCLASS64;
        img[5] = ELFDATA2LSB;
        img[6] = 1;
        img[16..18].copy_from_slice(&1u16.to_le_bytes()); // ET_REL
        img[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        img[20..24].copy_from_slice(&1u32.to_le_bytes());
        img[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
        img[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
        img[60..62].copy_from_slice(&9u16.to_le_bytes()); // e_shnum
        img[62..64].copy_from_slice(&8u16.to_le_bytes()); // e_shstrndx

        // 1: .text
        let text_off = img.len() as u64;
        let text_bytes = [0x55u8, 0x48, 0x89, 0xe5, 0xc3, 0x90, 0x90, 0x90];
        img.extend_from_slice(&text_bytes);

        // 2: .rodata
        let rodata_off = img.len() as u64;
        let rodata_bytes = b"hello world\0secret_key_123\0";
        img.extend_from_slice(rodata_bytes);

        // 3: .data
        let data_off = img.len() as u64;
        let data_bytes = [1u8, 2, 3, 4, 5, 6, 7, 8];
        img.extend_from_slice(&data_bytes);

        // 5: .debug_info
        let dbg_off = img.len() as u64;
        let dbg_bytes = b"debug_only_str\0";
        img.extend_from_slice(dbg_bytes);

        // 7: .strtab
        let mut strtab = vec![0u8];
        let fn_name_off = strtab.len() as u32;
        strtab.extend_from_slice(func_name.as_bytes());
        strtab.push(0);
        let local_var_off = strtab.len() as u32;
        strtab.extend_from_slice(b"local_helper");
        strtab.push(0);
        let global_data_off = strtab.len() as u32;
        strtab.extend_from_slice(b"global_buf");
        strtab.push(0);
        let ext_undef_off = strtab.len() as u32;
        strtab.extend_from_slice(b"external_puts");
        strtab.push(0);

        // 6: .symtab
        while img.len() % 8 != 0 {
            img.push(0);
        }
        let symtab_off = img.len() as u64;
        // 0: STN_UNDEF
        push_elf64_sym(&mut img, 0, 0, 0, 0, 0, 0);
        // 1: local_helper in .text (shndx=1)
        push_elf64_sym(&mut img, local_var_off, STB_LOCAL, 2, 1, 0x4, 4);
        // 2: global func in .text (shndx=1)
        push_elf64_sym(&mut img, fn_name_off, STB_GLOBAL, 2, 1, 0x0, 5);
        // 3: global_buf in .data (shndx=3)
        push_elf64_sym(&mut img, global_data_off, STB_GLOBAL, 1, 3, 0x10, 8);
        // 4: external_puts undefined (shndx=0)
        push_elf64_sym(&mut img, ext_undef_off, STB_GLOBAL, 0, 0, 0, 0);
        let symtab_size = (img.len() as u64) - symtab_off;

        let strtab_off = img.len() as u64;
        img.extend_from_slice(&strtab);

        // 8: .shstrtab
        let mut shstr = vec![0u8];
        let n_text = shstr.len() as u32;
        shstr.extend_from_slice(b".text\0");
        let n_rodata = shstr.len() as u32;
        shstr.extend_from_slice(b".rodata\0");
        let n_data = shstr.len() as u32;
        shstr.extend_from_slice(b".data\0");
        let n_bss = shstr.len() as u32;
        shstr.extend_from_slice(b".bss\0");
        let n_dbg = shstr.len() as u32;
        shstr.extend_from_slice(b".debug_info\0");
        let n_symtab = shstr.len() as u32;
        shstr.extend_from_slice(b".symtab\0");
        let n_strtab = shstr.len() as u32;
        shstr.extend_from_slice(b".strtab\0");
        let n_shstr = shstr.len() as u32;
        shstr.extend_from_slice(b".shstrtab\0");
        let shstr_off = img.len() as u64;
        img.extend_from_slice(&shstr);

        while img.len() % 8 != 0 {
            img.push(0);
        }
        let shoff = img.len() as u64;
        img[40..48].copy_from_slice(&shoff.to_le_bytes());

        // Section headers 0..=8
        push_elf64_shdr(&mut img, 0, SHT_NULL, 0, 0, 0, 0, 0, 0, 0, 0);
        push_elf64_shdr(&mut img, n_text, SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, 0, text_off, text_bytes.len() as u64, 0, 0, 4, 0);
        push_elf64_shdr(&mut img, n_rodata, SHT_PROGBITS, SHF_ALLOC, 0, rodata_off, rodata_bytes.len() as u64, 0, 0, 1, 0);
        push_elf64_shdr(&mut img, n_data, SHT_PROGBITS, SHF_ALLOC | SHF_WRITE, 0, data_off, data_bytes.len() as u64, 0, 0, 4, 0);
        push_elf64_shdr(&mut img, n_bss, SHT_NOBITS, SHF_ALLOC | SHF_WRITE, 0, data_off + data_bytes.len() as u64, 16, 0, 0, 4, 0);
        push_elf64_shdr(&mut img, n_dbg, SHT_PROGBITS, 0, 0, dbg_off, dbg_bytes.len() as u64, 0, 0, 1, 0);
        push_elf64_shdr(&mut img, n_symtab, SHT_SYMTAB, 0, 0, symtab_off, symtab_size, 7, 2, 8, 24);
        push_elf64_shdr(&mut img, n_strtab, SHT_STRTAB, 0, 0, strtab_off, strtab.len() as u64, 0, 0, 1, 0);
        push_elf64_shdr(&mut img, n_shstr, SHT_STRTAB, 0, 0, shstr_off, shstr.len() as u64, 0, 0, 1, 0);

        img
    }

    #[test]
    fn roundtrip_ar_nm_strings_strip() {
        let mut sys = BintoolsTestSys::default();
        let obj1 = make_synthetic_elf64("alpha_func");
        let obj2 = make_synthetic_elf64("beta_very_long_object_symbol");
        sys.mock.files.insert(b"alpha.o".to_vec(), obj1.clone());
        sys.mock
            .files
            .insert(b"very_long_member_name_beta.o".to_vec(), obj2.clone());

        // 1. ar rcs libtest.a alpha.o very_long_member_name_beta.o
        let rc = run_ar(
            b"ar",
            &[b"rcs", b"libtest.a", b"alpha.o", b"very_long_member_name_beta.o"],
            &mut sys,
        );
        assert_eq!(rc, 0);
        let ar_bytes = sys.mock.files.get(b"libtest.a".as_slice()).unwrap().clone();
        let parsed = parse_ar_archive(&ar_bytes).unwrap();
        assert_eq!(parsed.members.len(), 2);
        assert_eq!(parsed.members[0].name, b"alpha.o");
        assert_eq!(parsed.members[1].name, b"very_long_member_name_beta.o");
        assert!(parsed.symtab.iter().any(|e| e.name == b"alpha_func"));
        assert!(parsed
            .symtab
            .iter()
            .any(|e| e.name == b"beta_very_long_object_symbol"));

        // 2. ar -t libtest.a
        sys.mock.stdout.clear();
        assert_eq!(run_ar(b"ar", &[b"-t", b"libtest.a"], &mut sys), 0);
        assert_eq!(
            sys.mock.stdout,
            b"alpha.o\nvery_long_member_name_beta.o\n"
        );

        // 3. nm on archive with -P and -g
        sys.mock.stdout.clear();
        assert_eq!(run_nm(b"nm", &[b"-P", b"-g", b"libtest.a"], &mut sys), 0);
        let nm_out = alloc::string::String::from_utf8(sys.mock.stdout.clone()).unwrap();
        assert!(nm_out.contains("alpha_func T 0 5\n"));
        assert!(nm_out.contains("global_buf D 10 8\n"));
        assert!(nm_out.contains("external_puts U\n"));
        assert!(nm_out.contains("beta_very_long_object_symbol T 0 5\n"));
        assert!(!nm_out.contains("local_helper"));

        // 4. strings on ELF64: default scans SHF_ALLOC only, -a scans whole file including .debug_info
        sys.mock.stdout.clear();
        assert_eq!(
            run_strings(b"strings", &[b"-t", b"x", b"alpha.o"], &mut sys),
            0
        );
        let str_alloc = alloc::string::String::from_utf8(sys.mock.stdout.clone()).unwrap();
        assert!(str_alloc.contains("hello world\n"));
        assert!(str_alloc.contains("secret_key_123\n"));
        assert!(!str_alloc.contains("debug_only_str"));

        sys.mock.stdout.clear();
        assert_eq!(run_strings(b"strings", &[b"-a", b"alpha.o"], &mut sys), 0);
        let str_all = alloc::string::String::from_utf8(sys.mock.stdout.clone()).unwrap();
        assert!(str_all.contains("debug_only_str\n"));

        // 5. strip -s -o alpha.stripped.o -p alpha.o
        sys.mock.stats.insert(
            b"alpha.o".to_vec(),
            FileStat {
                mode: 0o100755,
                atime_sec: 1111,
                atime_nsec: 22,
                mtime_sec: 3333,
                mtime_nsec: 44,
                size: obj1.len() as i64,
                ..Default::default()
            },
        );
        sys.mock.stdout.clear();
        sys.mock.stderr.clear();
        assert_eq!(
            run_strip(
                b"strip",
                &[b"-s", b"-p", b"-o", b"alpha.stripped.o", b"alpha.o"],
                &mut sys,
            ),
            0
        );
        let stripped = sys.mock.files.get(b"alpha.stripped.o".as_slice()).unwrap().clone();
        assert!(stripped.len() < obj1.len());
        let stripped_elf = parse_elf(&stripped).unwrap();
        assert!(!stripped_elf.sections.iter().any(|s| s.sh_type == SHT_SYMTAB));
        assert!(!stripped_elf.sections.iter().any(|s| s.name == b".debug_info"));
        assert!(stripped_elf.sections.iter().any(|s| s.name == b".text"));
        assert!(stripped_elf.sections.iter().any(|s| s.name == b".rodata"));
        assert!(stripped_elf.sections.iter().any(|s| s.name == b".shstrtab"));
        assert_eq!(
            sys.utimens_calls.last().unwrap(),
            &(
                b"alpha.stripped.o".to_vec(),
                Some([(1111, 22), (3333, 44)])
            )
        );

        // nm on stripped object reports no symbols and exits 0
        sys.mock.stdout.clear();
        sys.mock.stderr.clear();
        assert_eq!(run_nm(b"nm", &[b"alpha.stripped.o"], &mut sys), 0);
        assert!(sys.mock.stderr.ends_with(b"no symbols\n"));
    }

    #[test]
    fn ar_bsd_longname_and_delete_move() {
        let mut sys = BintoolsTestSys::default();
        // Construct a BSD `#1/<len>` archive manually
        let mut bsd_ar = Vec::new();
        bsd_ar.extend_from_slice(AR_MAGIC);
        let fname = b"bsd_long_member_name.txt";
        let content = b"payload_here";
        let mut payload = Vec::new();
        payload.extend_from_slice(fname);
        payload.extend_from_slice(content);
        push_ar_header(&mut bsd_ar, b"#1/24", 100, 0, 0, 0o100644, payload.len());
        bsd_ar.extend_from_slice(&payload);

        let parsed = parse_ar_archive(&bsd_ar).unwrap();
        assert_eq!(parsed.members.len(), 1);
        assert_eq!(parsed.members[0].name, fname);
        assert_eq!(parsed.members[0].data, content);

        sys.mock.files.insert(b"bsd.a".to_vec(), bsd_ar);
        assert_eq!(run_ar(b"ar", &[b"-p", b"bsd.a"], &mut sys), 0);
        assert_eq!(sys.mock.stdout, content);
    }

    #[test]
    fn strip_debug_keeps_symtab_and_remaps_links() {
        let mut sys = BintoolsTestSys::default();
        let obj = make_synthetic_elf64("keep_me");
        sys.mock.files.insert(b"dbg.o".to_vec(), obj);
        assert_eq!(run_strip(b"strip", &[b"-g", b"dbg.o"], &mut sys), 0);
        let stripped = sys.mock.files.get(b"dbg.o".as_slice()).unwrap();
        let elf = parse_elf(stripped).unwrap();
        assert!(!elf.sections.iter().any(|s| s.name == b".debug_info"));
        let sym_sec = elf.sections.iter().find(|s| s.sh_type == SHT_SYMTAB).unwrap();
        let str_sec = elf.sections.get(sym_sec.sh_link as usize).unwrap();
        assert_eq!(str_sec.name, b".strtab");
    }

    #[test]
    fn c17_flag_construction_and_exec() {
        let mut sys = BintoolsTestSys::default();
        sys.mock
            .env
            .push((b"PATH".to_vec(), b"/usr/local/bin:/usr/bin".to_vec()));
        sys.mock.files.insert(b"/usr/bin/gcc".to_vec(), Vec::new());
        sys.mock.stats.insert(
            b"/usr/bin/gcc".to_vec(),
            FileStat {
                mode: 0o100755,
                ..Default::default()
            },
        );
        sys.exec_reply = Ok((0, b"compiled ok\n".to_vec(), b"warn: unused\n".to_vec()));

        let rc = run_c17(
            b"c17",
            &[
                b"-U",
                b"FOO",
                b"-D",
                b"FOO=1",
                b"-D",
                b"BAR=2",
                b"-I",
                b"inc",
                b"-O",
                b"2",
                b"-g",
                b"-L",
                b"lib1",
                b"main.c",
                b"-l",
                b"m",
                b"-o",
                b"prog",
            ],
            &mut sys,
        );
        assert_eq!(rc, 0);
        assert_eq!(sys.mock.stdout, b"compiled ok\n");
        assert_eq!(sys.mock.stderr, b"warn: unused\n");
        assert_eq!(sys.exec_calls.len(), 1);
        let (prog, argv) = &sys.exec_calls[0];
        assert_eq!(prog, b"/usr/bin/gcc");
        let expected: Vec<&[u8]> = vec![
            b"/usr/bin/gcc",
            b"-std=c17",
            b"-g",
            b"-O2",
            b"-o",
            b"prog",
            b"-Iinc",
            b"-DFOO=1",
            b"-DBAR=2",
            b"-UFOO",
            b"-Llib1",
            b"main.c",
            b"-lm",
        ];
        let actual: Vec<&[u8]> = argv.iter().map(|v| v.as_slice()).collect();
        assert_eq!(actual, expected);
    }

    #[test]
    fn malformed_elf_and_ar_no_panic() {
        let mut sys = BintoolsTestSys::default();
        sys.mock.files.insert(b"bad.o".to_vec(), b"\x7fELF\x02\x01\x01\x00truncated".to_vec());
        assert_eq!(run_nm(b"nm", &[b"bad.o"], &mut sys), 1);
        assert_eq!(run_strip(b"strip", &[b"bad.o"], &mut sys), 1);
        assert_eq!(run_strings(b"strings", &[b"bad.o"], &mut sys), 0);

        sys.mock.files.insert(b"bad.a".to_vec(), b"!<arch>\ngarbage_header".to_vec());
        assert_eq!(run_ar(b"ar", &[b"-t", b"bad.a"], &mut sys), 1);
        assert_eq!(run_nm(b"nm", &[b"bad.a"], &mut sys), 1);
    }

    #[test]
    fn elf32_be_dynsym_and_pt_load_strip() {
        // Synthetic ELF32 Big-Endian ET_EXEC with PT_LOAD, .text, .dynsym, .dynstr, .symtab, .strtab, .shstrtab
        let mut img = vec![0u8; 52 + 32]; // Ehdr32 (52) + 1 Phdr32 (32)
        img[0..4].copy_from_slice(ELF_MAGIC);
        img[4] = ELFCLASS32;
        img[5] = ELFDATA2MSB;
        img[6] = 1;
        img[16..18].copy_from_slice(&2u16.to_be_bytes()); // ET_EXEC
        img[18..20].copy_from_slice(&20u16.to_be_bytes()); // EM_PPC
        img[20..24].copy_from_slice(&1u32.to_be_bytes());
        img[28..32].copy_from_slice(&52u32.to_be_bytes()); // e_phoff = 52
        img[40..42].copy_from_slice(&52u16.to_be_bytes()); // e_ehsize
        img[42..44].copy_from_slice(&32u16.to_be_bytes()); // e_phentsize
        img[44..46].copy_from_slice(&1u16.to_be_bytes()); // e_phnum = 1
        img[46..48].copy_from_slice(&40u16.to_be_bytes()); // e_shentsize
        img[48..50].copy_from_slice(&7u16.to_be_bytes()); // e_shnum = 7
        img[50..52].copy_from_slice(&6u16.to_be_bytes()); // e_shstrndx = 6

        // .text at 84
        let text_off = img.len() as u32;
        img.extend_from_slice(b"\x4e\x80\x00\x20"); // blr

        // .dynstr
        let dynstr = b"\0dyn_api\0";
        let dynstr_off = img.len() as u32;
        img.extend_from_slice(dynstr);

        // .dynsym (2 entries * 16 bytes)
        while img.len() % 4 != 0 {
            img.push(0);
        }
        let dynsym_off = img.len() as u32;
        img.extend_from_slice(&[0u8; 16]);
        img.extend_from_slice(&1u32.to_be_bytes()); // st_name = 1 ("dyn_api")
        img.extend_from_slice(&0x1000u32.to_be_bytes()); // st_value
        img.extend_from_slice(&4u32.to_be_bytes()); // st_size
        img.push((STB_GLOBAL << 4) | 2); // STT_FUNC
        img.push(0);
        img.extend_from_slice(&1u16.to_be_bytes()); // shndx = 1 (.text)
        let alloc_end = img.len() as u32;

        // Patch PT_LOAD (offset 52): p_type=1, p_offset=0, p_vaddr=0x1000, p_paddr=0x1000, p_filesz=alloc_end, p_memsz=alloc_end
        img[52..56].copy_from_slice(&1u32.to_be_bytes());
        img[56..60].copy_from_slice(&0u32.to_be_bytes());
        img[60..64].copy_from_slice(&0x1000u32.to_be_bytes());
        img[64..68].copy_from_slice(&0x1000u32.to_be_bytes());
        img[68..72].copy_from_slice(&alloc_end.to_be_bytes());
        img[72..76].copy_from_slice(&alloc_end.to_be_bytes());

        // .strtab & .symtab (non-alloc, to be stripped)
        let strtab = b"\0static_sym\0";
        let strtab_off = img.len() as u32;
        img.extend_from_slice(strtab);
        while img.len() % 4 != 0 {
            img.push(0);
        }
        let symtab_off = img.len() as u32;
        img.extend_from_slice(&[0u8; 16]);
        img.extend_from_slice(&1u32.to_be_bytes());
        img.extend_from_slice(&0x1000u32.to_be_bytes());
        img.extend_from_slice(&4u32.to_be_bytes());
        img.push((STB_LOCAL << 4) | 2);
        img.push(0);
        img.extend_from_slice(&1u16.to_be_bytes());

        // .shstrtab
        let shstr = b"\0.text\0.dynstr\0.dynsym\0.symtab\0.strtab\0.shstrtab\0";
        let shstr_off = img.len() as u32;
        img.extend_from_slice(shstr);

        while img.len() % 4 != 0 {
            img.push(0);
        }
        let shoff = img.len() as u32;
        img[32..36].copy_from_slice(&shoff.to_be_bytes());

        let push_sh32 = |out: &mut Vec<u8>, name: u32, ty: u32, fl: u32, off: u32, sz: u32, link: u32, entsz: u32| {
            out.extend_from_slice(&name.to_be_bytes());
            out.extend_from_slice(&ty.to_be_bytes());
            out.extend_from_slice(&fl.to_be_bytes());
            out.extend_from_slice(&0u32.to_be_bytes());
            out.extend_from_slice(&off.to_be_bytes());
            out.extend_from_slice(&sz.to_be_bytes());
            out.extend_from_slice(&link.to_be_bytes());
            out.extend_from_slice(&0u32.to_be_bytes());
            out.extend_from_slice(&4u32.to_be_bytes());
            out.extend_from_slice(&entsz.to_be_bytes());
        };
        push_sh32(&mut img, 0, SHT_NULL, 0, 0, 0, 0, 0);
        push_sh32(&mut img, 1, SHT_PROGBITS, (SHF_ALLOC | SHF_EXECINSTR) as u32, text_off, 4, 0, 0);
        push_sh32(&mut img, 7, SHT_STRTAB, SHF_ALLOC as u32, dynstr_off, dynstr.len() as u32, 0, 0);
        push_sh32(&mut img, 15, SHT_DYNSYM, SHF_ALLOC as u32, dynsym_off, 32, 2, 16);
        push_sh32(&mut img, 23, SHT_SYMTAB, 0, symtab_off, 32, 5, 16);
        push_sh32(&mut img, 31, SHT_STRTAB, 0, strtab_off, strtab.len() as u32, 0, 0);
        push_sh32(&mut img, 39, SHT_STRTAB, 0, shstr_off, shstr.len() as u32, 0, 0);

        let mut sys = BintoolsTestSys::default();
        sys.mock.files.insert(b"ppc.elf".to_vec(), img.clone());
        assert_eq!(run_strip(b"strip", &[b"-s", b"ppc.elf"], &mut sys), 0);
        let stripped = sys.mock.files.get(b"ppc.elf".as_slice()).unwrap().clone();
        // Program headers and allocated sections [52..alloc_end] must be preserved byte-for-byte
        assert_eq!(&stripped[52..alloc_end as usize], &img[52..alloc_end as usize]);
        let elf = parse_elf(&stripped).unwrap();
        assert_eq!(elf.header.class, ElfClass::Elf32);
        assert_eq!(elf.header.endian, ElfEndian::Big);
        // .dynsym sh_link must still point to .dynstr (index 2)
        let dynsym = elf.sections.iter().find(|s| s.sh_type == SHT_DYNSYM).unwrap();
        assert_eq!(elf.sections[dynsym.sh_link as usize].name, b".dynstr");

        // nm falls back to .dynsym after .symtab is stripped
        sys.mock.stdout.clear();
        assert_eq!(run_nm(b"nm", &[b"-t", b"x", b"ppc.elf"], &mut sys), 0);
        assert_eq!(sys.mock.stdout, b"00001000 T dyn_api\n");
    }

    #[test]
    fn ar_ops_delete_move_extract_and_raw_bytes() {
        let mut sys = BintoolsTestSys::default();
        let raw_name = b"raw_\xff_file.bin".to_vec();
        sys.mock.files.insert(raw_name.clone(), b"RAWDATA".to_vec());
        sys.mock.files.insert(b"a.txt".to_vec(), b"AAA".to_vec());
        sys.mock.files.insert(b"b.txt".to_vec(), b"BBB".to_vec());
        sys.mock.files.insert(b"c.txt".to_vec(), b"CCC".to_vec());

        assert_eq!(
            run_ar(b"ar", &[b"-r", b"-c", b"lib.a", b"a.txt", b"b.txt", b"c.txt", &raw_name], &mut sys),
            0
        );
        // Move a.txt after c.txt
        assert_eq!(run_ar(b"ar", &[b"-m", b"-a", b"c.txt", b"lib.a", b"a.txt"], &mut sys), 0);
        // Delete b.txt
        assert_eq!(run_ar(b"ar", &[b"-d", b"lib.a", b"b.txt"], &mut sys), 0);

        sys.mock.stdout.clear();
        assert_eq!(run_ar(b"ar", &[b"-t", b"lib.a"], &mut sys), 0);
        let mut expected_list = b"c.txt\na.txt\n".to_vec();
        expected_list.extend_from_slice(&raw_name);
        expected_list.push(b'\n');
        assert_eq!(sys.mock.stdout, expected_list);

        // Extract with -C fails because a.txt already exists
        assert_eq!(run_ar(b"ar", &[b"-x", b"-C", b"lib.a", b"a.txt"], &mut sys), 1);
        // Extract without -C overwrites
        sys.mock.files.remove(b"a.txt".as_slice());
        assert_eq!(run_ar(b"ar", &[b"-x", b"lib.a", b"a.txt"], &mut sys), 0);
        assert_eq!(sys.mock.files.get(b"a.txt".as_slice()), Some(&b"AAA".to_vec()));
    }
}
