// SPDX-License-Identifier: GPL-3.0-or-later

//! POSIX.1-2024 binary utilities: `ar`, `ranlib`, `nm`, `strings`, and `strip`.

use alloc::borrow::Cow;
use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::ar::{AR_HEADER_BYTES, next_member_offset};
use rustbox_core::byte_io::{
    Endian as ElfEndian, cstr_at as cstr_from_table, get_u16 as read_u16, get_u32 as read_u32,
    get_u64 as read_u64, put_u16 as write_u16, put_u32 as write_u32, put_u64 as write_u64,
};
use rustbox_core::diag::format_error;
use rustbox_core::elf::{
    ElfClass, ElfHeader, ElfPhdr as ElfProgHeader, ElfShdr as ElfSection, SHT_NOBITS,
    elf_section_bytes as section_bytes, is_elf_magic, parse_elf_header, parse_elf_phdrs,
    parse_elf_shdrs,
};
use rustbox_core::limits::{
    MAX_ARCHIVE_ENTRIES, MAX_ARCHIVE_ITEM_BYTES, MAX_NESTING_DEPTH, MAX_PATH_BYTES,
    ResourceBudget,
};
use rustbox_core::utmp::{MONTH_ABBR, unix_to_ymd_hms_utc};
use rustbox_sys::Sys;

use crate::common::{emit_stderr, read_all_stdin, write_stdout_checked};

const ENOENT: i32 = 2;

const AR_MAGIC: &[u8; 8] = b"!<arch>\n";
const AR_THIN_MAGIC: &[u8; 8] = b"!<thin>\n";
const AR_FMAG: &[u8; 2] = b"`\n";
const MAX_AR_NAME_EXPANSION_RATIO: u32 = 4;
const MAX_AR_DECODED_NAME_BYTES: usize = 16 * 1024 * 1024;
const AR_SMALL_NAME_SLACK_BYTES: usize = 64 * 1024;

#[cfg(test)]
use rustbox_core::elf::ELF_MAGIC;
#[cfg(test)]
const ELFCLASS32: u8 = 1;
#[cfg(test)]
const ELFCLASS64: u8 = 2;
#[cfg(test)]
const ELFDATA2LSB: u8 = 1;
#[cfg(test)]
const ELFDATA2MSB: u8 = 2;

const SHT_NULL: u32 = 0;
const SHT_SYMTAB: u32 = 2;
const SHT_STRTAB: u32 = 3;
const SHT_RELA: u32 = 4;
const SHT_REL: u32 = 9;
const SHT_DYNSYM: u32 = 11;
const SHT_GROUP: u32 = 17;
const SHT_LLVM_ADDRSIG: u32 = 0x6fff4c03;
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NumRadix {
    Hex,
    Oct,
    Dec,
}

impl NumRadix {
    fn digits(self, mut value: u64, buf: &mut [u8; 22]) -> &[u8] {
        let mut i = buf.len();
        loop {
            let (quotient, digit) = match self {
                Self::Oct => (value >> 3, value & 7),
                Self::Dec => (value / 10, value % 10),
                Self::Hex => (value >> 4, value & 15),
            };
            i -= 1;
            buf[i] = b"0123456789abcdef"[digit as usize];
            if quotient == 0 {
                return &buf[i..];
            }
            value = quotient;
        }
    }
}

fn push_nm_value(out: &mut Vec<u8>, value: u64, radix: NumRadix, width: usize) {
    let mut buf = [0; 22];
    let digits = radix.digits(value, &mut buf);
    out.extend(core::iter::repeat_n(b'0', width.saturating_sub(digits.len())));
    out.extend_from_slice(digits);
}

#[derive(Clone, Debug)]
struct ElfSymbol<'a> {
    name: &'a [u8],
    st_info: u8,
    st_shndx: u32,
    st_value: u64,
    st_size: u64,
}

#[derive(Clone, Debug)]
struct ElfObject<'a> {
    header: ElfHeader,
    shstrndx: usize,
    prog_headers: Vec<ElfProgHeader>,
    sections: Vec<ElfSection<'a>>,
}

fn parse_elf(data: &[u8]) -> Option<ElfObject<'_>> {
    parse_elf_with_header(data, parse_elf_header(data).ok()?)
}

fn parse_elf_with_header(data: &[u8], header: ElfHeader) -> Option<ElfObject<'_>> {
    let prog_headers = parse_elf_phdrs(data, &header, true)?;
    let (sections, shstrndx) = parse_elf_shdrs(data, &header, true)?;
    Some(ElfObject {
        header,
        shstrndx,
        prog_headers,
        sections,
    })
}

fn parse_elf_symbols<'a>(data: &'a [u8], obj: &ElfObject, symtab_idx: usize) -> Option<Vec<ElfSymbol<'a>>> {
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
    let mut out = Vec::new();
    let _ = out.try_reserve(count.min(65536));
    let max_sym_name_bytes = data.len().saturating_mul(8).clamp(256 * 1024, 32 * 1024 * 1024);
    let mut total_sym_name_bytes = 0usize;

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
            &[][..]
        } else {
            let s = cstr_from_table(strbytes, usize::try_from(st_name).ok()?);
            if s.len() > 65536 {
                return None;
            }
            total_sym_name_bytes = total_sym_name_bytes.saturating_add(s.len());
            if total_sym_name_bytes > max_sym_name_bytes {
                return None;
            }
            s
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

/// An ELF object requires an archive map even when it exports no symbols.
fn append_ar_symbols<'a>(
    data: &'a [u8],
    obj: &ElfObject,
    relative_header: usize,
    entries: &mut Vec<(usize, &'a [u8])>,
) -> Result<(), &'static [u8]> {
    if let Some(idx) = obj.sections.iter().position(|s| s.sh_type == SHT_SYMTAB) {
        let syms = parse_elf_symbols(data, obj, idx).ok_or(b"invalid ELF symbol table".as_slice())?;
        entries.extend(syms.into_iter().skip(1).filter(|sym| {
            matches!(sym.st_info >> 4, STB_GLOBAL | STB_WEAK | STB_GNU_UNIQUE)
                && sym.st_shndx != SHN_UNDEF
                && !sym.name.is_empty()
        }).map(|sym| (relative_header, sym.name)));
    }
    Ok(())
}

// ============================================================================
// Archive (`!<arch>\n`) parser & writer
// ============================================================================

#[derive(Clone, Debug)]
struct ArMember<'a> {
    size: usize,
    name: Cow<'a, [u8]>,
    mtime: i64,
    uid: u32,
    gid: u32,
    mode: u32,
    data: Cow<'a, [u8]>,
}

#[derive(Clone, Debug)]
struct ArSymtabEntry<'a> {
    offset: u32,
    name: &'a [u8],
}

#[derive(Clone, Debug, Default)]
struct ArArchive<'a> {
    symtab: Vec<ArSymtabEntry<'a>>,
    members: Vec<ArMember<'a>>,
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

fn parse_ar_symtab(payload: &[u8]) -> Option<Vec<ArSymtabEntry<'_>>> {
    if payload.len() < 4 {
        return None;
    }
    let count = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]) as usize;
    if count as u64 > MAX_ARCHIVE_ENTRIES {
        return None;
    }
    let offsets_end = 4usize.checked_add(count.checked_mul(4)?)?;
    if offsets_end > payload.len() {
        return None;
    }
    let mut pos = offsets_end;
    let mut entries = Vec::new();
    entries.try_reserve(count).ok()?;
    for i in 0..count {
        let off_pos = 4usize.checked_add(i.checked_mul(4)?)?;
        let off_bytes = payload.get(off_pos..off_pos + 4)?;
        let member_off = u32::from_be_bytes([off_bytes[0], off_bytes[1], off_bytes[2], off_bytes[3]]);
        let tail = payload.get(pos..)?;
        let nul = tail.iter().position(|&b| b == 0)?;
        let name = &tail[..nul];
        pos = pos.checked_add(nul + 1)?;
        entries.push(ArSymtabEntry {
            offset: member_off,
            name,
        });
    }
    Some(entries)
}

/// Inspect at most one permitted name plus its terminator. The caller charges
/// every accepted span to its cumulative name budget before copying it.
fn decode_gnu_longname(table: &[u8], off: usize) -> Result<&[u8], &'static [u8]> {
    if off >= table.len() {
        return Err(b"invalid GNU long name entry");
    }
    let tail = &table[off..];
    let prefix = &tail[..tail.len().min(MAX_PATH_BYTES + 2)];
    let end = prefix.iter().position(|b| matches!(b, b'\n' | 0)).unwrap_or(prefix.len());
    let name = prefix[..end].strip_suffix(b"/").unwrap_or(&prefix[..end]);
    if name.len() > MAX_PATH_BYTES {
        return Err(b"archive member name exceeds maximum length");
    }
    Ok(name)
}

fn parse_ar_archive(data: &[u8]) -> Result<ArArchive<'_>, &'static [u8]> {
    parse_ar_members(data, None)
}

fn parse_ar_members(data: &[u8], table_limits: Option<ResourceBudget>) -> Result<ArArchive<'_>, &'static [u8]> {
    let thin = data.starts_with(AR_THIN_MAGIC);
    if thin && table_limits.is_none() {
        return Err(b"thin archives are not supported");
    }
    if !thin && !data.starts_with(AR_MAGIC) {
        return Err(b"file format not recognized");
    }

    let mut pos = AR_MAGIC.len();
    let mut longnames: &[u8] = &[];
    let mut symtab: Vec<ArSymtabEntry> = Vec::new();
    let mut members: Vec<ArMember> = Vec::new();

    let mut budget = ResourceBudget::new(
        MAX_ARCHIVE_ITEM_BYTES,
        MAX_NESTING_DEPTH,
        MAX_ARCHIVE_ENTRIES,
        MAX_AR_NAME_EXPANSION_RATIO,
    );
    if let Some(limits) = table_limits {
        budget.max_item_bytes = budget.max_item_bytes.min(limits.max_item_bytes);
        budget.max_entries = budget.max_entries.min(limits.max_entries);
        budget.max_expansion_ratio = budget.max_expansion_ratio.min(limits.max_expansion_ratio);
    }
    let max_total_name_bytes = data
        .len()
        .saturating_mul(2)
        .max(AR_SMALL_NAME_SLACK_BYTES)
        .min(MAX_AR_DECODED_NAME_BYTES);
    let mut total_name_bytes: usize = 0;

    while pos < data.len() {
        // Allow optional padding newline if misaligned
        if pos + 1 == data.len() && data[pos] == b'\n' {
            break;
        }
        budget.record_entry().map_err(|e| e.as_bytes())?;
        let hdr = data
            .get(pos..pos.saturating_add(AR_HEADER_BYTES))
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
        budget
            .check_item_size(size as u64)
            .map_err(|e| e.as_bytes())?;

        // Thin members keep their logical size in the header. Only the index and
        // filename table have payload bytes in the archive itself.
        let external = thin && !matches!(raw_name, b"/" | b"//" | b"/SYM64/");
        let stored = if external { 0 } else { size };
        let payload_start = pos
            .checked_add(AR_HEADER_BYTES)
            .ok_or(b"archive offset overflow".as_slice())?;
        let payload_end = payload_start
            .checked_add(stored)
            .ok_or(b"archive size overflow".as_slice())?;
        let payload = data
            .get(payload_start..payload_end)
            .ok_or(b"truncated archive member".as_slice())?;

        pos = if stored % 2 == 1 && payload_end < data.len() {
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
            budget.record_io_and_check_ratio(size as u64, 0).map_err(|e| e.as_bytes())?;
            longnames = payload;
            continue;
        }
        if raw_name == b"__.SYMDEF"
            || raw_name == b"__.SYMDEF SORTED"
            || raw_name == b"__.SYMDEF_64"
            || raw_name == b"__.SYMDEF_64 SORTED"
        {
            continue;
        }

        let (name_slice, data_slice): (&[u8], &[u8]) = if let Some(rest) = raw_name.strip_prefix(b"#1/") {
            let name_len =
                parse_usize_ascii(rest).ok_or(b"invalid BSD long member name".as_slice())?;
            if name_len > payload.len() {
                return Err(b"truncated BSD long member name");
            }
            let raw_bsd = &payload[..name_len];
            let nul_end = raw_bsd.iter().position(|&b| b == 0).unwrap_or(raw_bsd.len());
            (&raw_bsd[..nul_end], &payload[name_len..])
        } else if let Some(rest) = raw_name.strip_prefix(b"/") {
            if external && rest.contains(&b':') {
                return Err(b"thin references into regular archives are not supported");
            }
            let off = parse_usize_ascii(rest).ok_or(b"invalid GNU long name offset".as_slice())?;
            (decode_gnu_longname(longnames, off)?, payload)
        } else {
            let stripped = raw_name.strip_suffix(b"/").unwrap_or(raw_name);
            (stripped, payload)
        };

        if name_slice.len() > MAX_PATH_BYTES {
            return Err(b"archive member name exceeds maximum length");
        }
        total_name_bytes = total_name_bytes
            .checked_add(name_slice.len())
            .ok_or(b"archive name table overflow".as_slice())?;
        if total_name_bytes > max_total_name_bytes {
            return Err(b"archive member name table exceeds safety limit");
        }
        budget
            .record_io_and_check_ratio(
                (AR_HEADER_BYTES.saturating_add(stored)) as u64,
                (name_slice.len().saturating_add(data_slice.len())) as u64,
            )
            .map_err(|e| e.as_bytes())?;

        members.push(ArMember {
            size: if external { size } else { data_slice.len() },
            name: Cow::Borrowed(name_slice),
            mtime,
            uid,
            gid,
            mode,
            data: Cow::Borrowed(data_slice),
        });
    }

    Ok(ArArchive { symtab, members })
}

fn push_ar_hdr_field(out: &mut Vec<u8>, value: u64, radix: NumRadix, width: usize) {
    let mut buf = [0; 22];
    let digits = radix.digits(value, &mut buf);
    let len = digits.len().min(width);
    out.extend_from_slice(&digits[..len]);
    out.extend(core::iter::repeat_n(b' ', width - len));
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
    push_ar_hdr_field(out, mtime_u, NumRadix::Dec, 12);
    push_ar_hdr_field(out, u64::from(uid), NumRadix::Dec, 6);
    push_ar_hdr_field(out, u64::from(gid), NumRadix::Dec, 6);
    push_ar_hdr_field(out, u64::from(mode), NumRadix::Oct, 8);
    push_ar_hdr_field(out, size as u64, NumRadix::Dec, 10);
    out.extend_from_slice(AR_FMAG);
}

fn needs_gnu_longname(name: &[u8]) -> bool {
    name.len() > 15 || name.contains(&b'/') || name.contains(&b' ')
}

fn build_ar_archive(members: &[ArMember], include_symtab: bool, thin_limits: Option<ResourceBudget>) -> Result<Vec<u8>, &'static [u8]> {
    let thin = thin_limits.is_some();
    let mut longnames_len = 0usize;
    let mut member_area_len = 0usize;
    let mut total_member_bytes = 0usize;
    let mut sym_entries = Vec::new();
    let mut write_symtab = false;
    for m in members {
        let relative_header = member_area_len;
        member_area_len = next_member_offset(relative_header, if thin { 0 } else { m.data.len() })
            .ok_or(b"archive size overflow".as_slice())?;
        total_member_bytes += m.data.len();
        if thin || needs_gnu_longname(&m.name) {
            longnames_len = longnames_len.checked_add(m.name.len() + 2)
                .ok_or(b"archive name table overflow".as_slice())?;
        }
        if include_symtab {
            let Ok(header) = parse_elf_header(&m.data) else { continue };
            // Relocatable objects, executables and shared objects are indexable.
            if !matches!(header.e_type, 1..=3) {
                continue;
            }
            let obj = parse_elf_with_header(&m.data, header).ok_or(b"malformed ELF member".as_slice())?;
            append_ar_symbols(&m.data, &obj, relative_header, &mut sym_entries)?;
            write_symtab = true;
        }
    }

    let max_symtab_bytes = total_member_bytes.saturating_mul(8).clamp(1024 * 1024, 32 * 1024 * 1024);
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
            if sz > max_symtab_bytes {
                return Err(b"symbol directory exceeds maximum size budget");
            }
        }
        sz
    } else {
        0
    };

    let mut first_member = AR_MAGIC.len();
    if write_symtab {
        first_member = next_member_offset(first_member, symtab_body_size)
            .ok_or(b"archive offset overflow".as_slice())?;
    }
    if longnames_len != 0 {
        first_member = next_member_offset(first_member, longnames_len)
            .ok_or(b"archive offset overflow".as_slice())?;
    }
    let archive_len = first_member.checked_add(member_area_len)
        .ok_or(b"archive size overflow".as_slice())?;
    if let Some(limits) = thin_limits {
        let entries = members.len() as u64 + u64::from(longnames_len != 0) + u64::from(write_symtab);
        if entries > limits.max_entries || archive_len as u64 > limits.max_item_bytes {
            return Err(b"archive exceeds resource budget");
        }
    }
    let mut out = Vec::new();
    out.try_reserve_exact(archive_len).map_err(|_| b"archive allocation failed".as_slice())?;
    out.extend_from_slice(if thin && !members.is_empty() { AR_THIN_MAGIC } else { AR_MAGIC });

    if write_symtab {
        push_ar_header(&mut out, b"/", 0, 0, 0, 0, symtab_body_size);
        let cnt = u32::try_from(sym_entries.len())
            .map_err(|_| b"too many archive symbols".as_slice())?;
        out.extend_from_slice(&cnt.to_be_bytes());
        for &(relative_header, _) in &sym_entries {
            let off_u32 = u32::try_from(first_member + relative_header)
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

    if longnames_len != 0 {
        if thin {
            // GNU counts the filename table's final newline in the stored length.
            out.extend_from_slice(b"//");
            out.resize(out.len() + 46, b' ');
            push_ar_hdr_field(&mut out, (longnames_len + longnames_len % 2) as u64, NumRadix::Dec, 10);
            out.extend_from_slice(AR_FMAG);
        } else {
            push_ar_header(&mut out, b"//", 0, 0, 0, 0, longnames_len);
        }
        for m in members {
            if thin || needs_gnu_longname(&m.name) {
                push_bytes!(out, m.name.as_ref(), b"/\n");
            }
        }
        if longnames_len % 2 == 1 {
            out.push(b'\n');
        }
    }

    let mut name_offset = 0usize;
    for m in members {
        let mut tag = [b' '; 16];
        if thin || needs_gnu_longname(&m.name) {
            tag[0] = b'/';
            let mut buf = [0; 22];
            let digits = NumRadix::Dec.digits(name_offset as u64, &mut buf);
            tag[1..].get_mut(..digits.len()).ok_or(b"archive name offset too large".as_slice())?
                .copy_from_slice(digits);
            name_offset += m.name.len() + 2;
        } else {
            tag[..m.name.len()].copy_from_slice(&m.name);
            tag[m.name.len()] = b'/';
        }
        push_ar_header(
            &mut out,
            &tag,
            m.mtime,
            m.uid,
            m.gid,
            m.mode,
            if thin { m.size } else { m.data.len() },
        );
        if !thin {
            out.extend_from_slice(&m.data);
            if m.data.len() % 2 == 1 {
                out.push(b'\n');
            }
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
    full_paths: bool,
    symtab: Option<bool>,
    update_newer: bool,
    verbose: bool,
    deterministic: Option<bool>,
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
        b'P' => opts.full_paths = true,
        b'D' => opts.deterministic = Some(true),
        b'U' => opts.deterministic = Some(false),
        b's' => opts.symtab = Some(true),
        b'S' => opts.symtab = Some(false),
        b'T' => opts.truncate_names = true,
        b'u' => opts.update_newer = true,
        b'v' => opts.verbose = true,
        other => {
            return Err(format!("invalid option -- '{}'", other as char).into_bytes());
        }
    }
    Ok(())
}

fn missing_ar_member(sys: &mut dyn Sys, program_name: &[u8], name: &[u8]) {
    let mut msg = Vec::new();
    if !program_name.is_empty() {
        push_bytes!(msg, rustbox_core::diag::short_program_name(program_name), b": ");
    }
    push_bytes!(msg, b"no entry ", name, b" in archive\n");
    emit_stderr(sys, &msg);
}

fn place_ar_members<'a>(
    members: &mut Vec<ArMember<'a>>,
    batch: Vec<ArMember<'a>>,
    position: Option<&[u8]>,
    mode: ArPosMode,
) -> Result<(), &'static [u8]> {
    let tail = members.len();
    let index = if let Some(name) = position {
        let needle = basename_bytes(name);
        members.iter().position(|m| m.name == needle)
            .ok_or(b"position member not found".as_slice())? + usize::from(mode == ArPosMode::After)
    } else {
        tail
    };
    members.extend(batch);
    members[index..].rotate_left(tail - index);
    Ok(())
}

fn format_ar_verbose_prefix(m: &ArMember) -> Vec<u8> {
    let perms = crate::copy_common::format_mode_rwx(m.mode);
    let (year, month, day, hour, min, _) = unix_to_ymd_hms_utc(m.mtime);
    let mon_idx = usize::try_from(month.saturating_sub(1)).unwrap_or(0).min(11);
    let mon = core::str::from_utf8(MONTH_ABBR[mon_idx]).unwrap_or("Jan");
    let perms_str = core::str::from_utf8(&perms).unwrap_or("rw-r--r--");
    format!(
        "{} {}/{} {:6} {} {:2} {:02}:{:02} {:4} ",
        perms_str,
        m.uid,
        m.gid,
        m.size,
        mon,
        day,
        hour,
        min,
        year
    )
    .into_bytes()
}

// Pin the explicitly named archive's parent for both the table read and every
// subsequent external object lookup.
fn read_ar_table(sys: &mut dyn Sys, root: i32, leaf: &[u8], limit: u64) -> Result<Vec<u8>, i32> {
    let fd = sys.openat_flags(root, leaf, 0, rustbox_sys::DD_O_NONBLOCK, 0, true, false)?;
    let result = crate::common::read_fd_bounded(sys, fd, usize::try_from(limit).unwrap_or(usize::MAX));
    let closed = sys.close_fd(fd);
    result.and_then(|data| closed.map(|()| data))
}

/// Inspect an external object using the same confined descriptor for metadata and I/O.
fn with_ar_object<T>(
    sys: &mut dyn Sys, root: i32, name: &[u8],
    inspect: impl FnOnce(&mut dyn Sys, i32, rustbox_sys::FileStat) -> Result<T, i32>,
) -> Result<T, i32> {
    let fd = crate::safe_fs::open_beneath_nofollow(sys, root, name, false, false, crate::safe_fs::STRICT_BENEATH_FLAGS)?;
    let result = sys.fstat_fd(fd).and_then(|st| {
        if st.mode & 0o170000 != 0o100000 { return Err(22); }
        inspect(sys, fd, st)
    });
    let closed = sys.close_fd(fd);
    result.and_then(|value| closed.map(|()| value))
}

struct ThinArchive {
    members: Vec<ArMember<'static>>,
    limits: ResourceBudget,
    name_bytes: usize,
}

impl ThinArchive {
    fn add(&mut self, name: Vec<u8>, size: usize, metadata: (i64, u32, u32, u32)) -> Result<(), i32> {
        if name.len() > MAX_PATH_BYTES || name.contains(&b'\n') { return Err(22); }
        if self.members.is_empty() { self.limits.record_entry().map_err(|_| 27)?; } // GNU filename table
        self.limits.record_entry().map_err(|_| 27)?;
        self.limits.check_item_size(size as u64).map_err(|_| 27)?;
        self.name_bytes += name.len() + 2;
        let encoded = 8 + AR_HEADER_BYTES * (self.members.len() + 2) + self.name_bytes + self.name_bytes % 2;
        if self.name_bytes > MAX_AR_DECODED_NAME_BYTES || encoded as u64 > self.limits.max_item_bytes { return Err(27); }
        self.members.try_reserve(1).map_err(|_| 12)?;
        let (mtime, uid, gid, mode) = metadata;
        self.members.push(ArMember { name: Cow::Owned(name), size, mtime, uid, gid, mode, data: Cow::Borrowed(&[]) });
        Ok(())
    }

    fn append(&mut self, sys: &mut dyn Sys, root: i32, name: &[u8], deterministic: bool) -> Result<(), i32> {
        with_ar_object(sys, root, name, |sys, fd, st| {
            let size = usize::try_from(st.size).map_err(|_| 27)?;
            self.limits.check_item_size(size as u64).map_err(|_| 27)?;
            let mut magic = [0u8; 8];
            if size >= magic.len() {
                let mut offset = 0;
                while offset < magic.len() {
                    match sys.pread_fd(fd, &mut magic[offset..], offset as i64) {
                        Ok(n) if n != 0 && n <= magic.len() - offset => offset += n,
                        Ok(_) => return Err(5),
                        Err(4) => continue,
                        Err(e) => return Err(e),
                    }
                }
            }
            if &magic == AR_MAGIC {
                // References into nonempty regular archives require a member-header offset.
                return if size == AR_MAGIC.len() { Ok(()) } else { Err(95) };
            }
            if &magic != AR_THIN_MAGIC {
                let metadata = if deterministic { (0, 0, 0, 0o644) } else { (st.mtime_sec, st.uid, st.gid, st.mode) };
                return self.add(name.to_vec(), size, metadata);
            }
            let remaining = self.limits.max_item_bytes - self.limits.total_in_bytes;
            if size as u64 > remaining { return Err(27); }
            let bytes = crate::common::read_fd_bounded(sys, fd, remaining as usize)?;
            if !bytes.starts_with(AR_THIN_MAGIC) { return Err(116); }
            self.limits.total_in_bytes += bytes.len() as u64;
            let nested = parse_ar_members(&bytes, Some(self.limits)).map_err(|_| 22)?;
            let prefix = name.iter().rposition(|&b| b == b'/').map_or(&[][..], |i| &name[..=i]);
            for m in nested.members {
                crate::safe_fs::validate_relative_beneath_path(&m.name)?;
                let mut path = prefix.to_vec();
                path.extend_from_slice(&m.name);
                with_ar_object(sys, root, &path, |_, _, stat| {
                    self.limits.check_item_size(stat.size as u64).map_err(|_| 27)
                })?;
                self.add(path, m.size, (m.mtime, m.uid, m.gid, m.mode))?;
            }
            Ok(())
        })
    }
}

fn encode_thin_archive(
    sys: &mut dyn Sys, root: i32, members: &mut [ArMember], index: bool, limits: ResourceBudget,
) -> Result<Vec<u8>, i32> {
    if index {
        let mut remaining = limits.max_item_bytes;
        for m in members.iter_mut() {
            let bytes = with_ar_object(sys, root, &m.name, |sys, fd, st| {
                if st.size as u64 > remaining { return Err(27); }
                crate::common::read_fd_bounded(sys, fd, remaining as usize)
            })?;
            remaining -= bytes.len() as u64;
            m.data = Cow::Owned(bytes);
        }
    }
    build_ar_archive(members, index, Some(limits)).map_err(|_| 22)
}

fn create_thin_archive(
    sys: &mut dyn Sys, root: i32, leaf: &[u8], parent: &[u8], files: &[&[u8]],
    opts: &ArOpts, limits: ResourceBudget,
) -> Result<(), i32> {
    use crate::common::{canonicalize_path, CanMode};
    match sys.fstat_at(root, leaf, false) {
        Err(ENOENT) => {}
        Err(e) => return Err(e),
        Ok(_) => return Err(17),
    }
    if parent.split(|&b| b == b'/').any(|c| c == b"..") { return Err(22); }
    limits.check_item_size(8).map_err(|_| 27)?;
    let mut archive = ThinArchive { members: Vec::new(), limits, name_bytes: 0 };
    let base = canonicalize_path(parent, CanMode::Missing, true, sys)?;
    for &file in files {
        if file.starts_with(b"/") || file.ends_with(b"/") || file.ends_with(b"/.") || file.split(|&b| b == b'/').any(|c| c == b"..") {
            return Err(22);
        }
        let path = canonicalize_path(file, CanMode::Missing, true, sys)?;
        let name = rustbox_core::relpath::compute_relpath(&path, &base).ok_or(22)?;
        archive.append(sys, root, &name, opts.deterministic.unwrap_or(true))?;
    }
    let data = encode_thin_archive(sys, root, &mut archive.members, opts.symtab != Some(false), limits)?;
    if data.len() as u64 > sys.prlimit64_call(0, 1, None)?.0 { return Err(27); }
    let (fd, temp) = crate::safe_fs::create_temp_excl_in_dir(sys, root, b".ar", 0o666)?;
    let publish = sys.write_fd(fd, &data).and(sys.close_fd(fd))
        .and_then(|()| sys.rename_noreplace_at(root, &temp, root, leaf, true));
    if publish.is_err() { let _ = sys.unlink_at(root, &temp, false); }
    publish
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

    let mut accept_keyletters = true;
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
        if arg == b"--thin" {
            opts.truncate_names = true;
            continue;
        }
        if arg == b"--plugin" {
            i += usize::from(i < args.len());
            continue;
        }
        if arg.starts_with(b"--plugin=") {
            continue;
        }
        if arg.starts_with(b"--") {
            let msg = format!("unrecognized option '{}'", alloc::string::String::from_utf8_lossy(arg));
            emit_diag(sys, program_name, None, msg.as_bytes());
            return 1;
        }
        let flags = if arg.starts_with(b"-") && arg.len() > 1 {
            &arg[1..]
        } else if accept_keyletters && !arg.is_empty() && arg != b"-" {
            arg
        } else {
            operands.push(arg);
            accept_keyletters = false;
            continue;
        };
        accept_keyletters = false;
        for &ch in flags {
            if let Err(msg) = apply_ar_flag(&mut opts, ch) {
                emit_diag(sys, program_name, None, &msg);
                return 1;
            }
        }
    }

    let op = match opts.op {
        None | Some(ArOp::Table) if opts.symtab == Some(true) => ArOp::SymtabOnly,
        Some(o) => o,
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

    let create_thin = opts.truncate_names && matches!(op, ArOp::Replace | ArOp::QuickAppend)
        && !opts.verbose && !opts.update_newer
        && opts.pos_mode == ArPosMode::None;
    // GNU validates the archive without rebuilding its index when no member moves.
    let empty_move = opts.truncate_names && op == ArOp::Move && file_operands.is_empty();
    if opts.truncate_names && !create_thin && !empty_move && matches!(op, ArOp::Replace | ArOp::QuickAppend | ArOp::Move) {
        emit_diag(sys, program_name, None, b"writing thin archives is not supported");
        return 1;
    }
    if op == ArOp::Table || create_thin || empty_move {
        let split = archive_path.iter().rposition(|&b| b == b'/').map_or(0, |i| i + 1);
        let (prefix, leaf) = archive_path.split_at(split);
        let parent = if prefix.is_empty() { b"." } else { prefix };
        let root = match sys.open_path_cloexec(parent) {
            Err(38) => sys.open_dir_readonly(parent),
            result => result,
        };
        let budget = crate::security_gate::resource_budget_for_env(b"ar", sys);
        let root = match root {
            Ok(root) => root,
            Err(38) if !create_thin && !empty_move => {
                // Without a pinned parent, only inline regular archives can be read.
                let bytes = read_ar_table(sys, rustbox_sys::AT_FDCWD, archive_path, budget.max_item_bytes);
                return ar_operation(sys, program_name, archive_path, file_operands, posname, opts, op, bytes, None);
            }
            Err(errno) => {
                emit_diag(sys, program_name, Some(errno), archive_path);
                return 1;
            }
        };
        let bytes = if create_thin { Err(ENOENT) } else { read_ar_table(sys, root, leaf, budget.max_item_bytes) };
        if create_thin || (empty_move && matches!(bytes, Err(ENOENT))) {
            let created = create_thin_archive(sys, root, leaf, parent, file_operands, &opts, budget);
            let _ = sys.close_fd(root);
            if let Err(e) = created {
                emit_diag(sys, program_name, Some(e), archive_path);
                return 1;
            }
            if !opts.create_quiet {
                let mut msg = b"creating ".to_vec();
                msg.extend_from_slice(archive_path);
                emit_diag(sys, program_name, None, &msg);
            }
            return 0;
        }
        let status = ar_operation(
            sys, program_name, archive_path, file_operands, posname, opts, op, bytes,
            Some((root, prefix, budget)),
        );
        let _ = sys.close_fd(root);
        return status;
    }
    let bytes = sys.read_file(archive_path);
    ar_operation(sys, program_name, archive_path, file_operands, posname, opts, op, bytes, None)
}

#[allow(clippy::too_many_arguments)]
fn ar_operation(
    sys: &mut dyn Sys, program_name: &[u8], archive_path: &[u8], file_operands: &[&[u8]],
    posname: Option<&[u8]>, opts: ArOpts, op: ArOp, archive_bytes: Result<Vec<u8>, i32>,
    table: Option<(i32, &[u8], ResourceBudget)>,
) -> i32 {
    let thin = archive_bytes.as_ref().is_ok_and(|bytes| bytes.starts_with(AR_THIN_MAGIC));
    let mut archive = match archive_bytes {
        Ok(ref bytes) => {
            if bytes.is_empty() && matches!(op, ArOp::Replace | ArOp::QuickAppend) {
                ArArchive::default()
            } else {
                match parse_ar_members(bytes, table.map(|(_, _, budget)| budget)) {
                    Ok(ar) => ar,
                    Err(msg) => {
                        let mut full = archive_path.to_vec();
                        push_bytes!(full, b": ", msg);
                        emit_diag(sys, program_name, None, &full);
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
            ArArchive::default()
        }
        Err(errno) => {
            emit_diag(sys, program_name, Some(errno), archive_path);
            return 1;
        }
    };

    let mut prefix: &[u8] = b"";
    if let Some((root, display_prefix, _)) = table.filter(|_| thin) {
        prefix = display_prefix;
        let mut max_output = 0usize;
        let overhead = prefix.len() + if opts.verbose { 96 } else { 1 };
        for m in &archive.members {
            max_output = max_output.saturating_add(overhead + m.name.len());
            if max_output > MAX_AR_DECODED_NAME_BYTES {
                emit_diag(sys, program_name, Some(27), archive_path);
                return 1;
            }
        }
        if let Err(errno) = archive.members.iter().try_for_each(|m| with_ar_object(sys, root, &m.name, |_, _, _| Ok(()))) {
            emit_diag(sys, program_name, Some(errno), archive_path);
            return 1;
        }
    }
    if op == ArOp::Move && opts.truncate_names && file_operands.is_empty() {
        return 0;
    }
    let mut exit_code = 0i32;

    match op {
        ArOp::Table | ArOp::Print => {
            let table = op == ArOp::Table;
            let mut out = Vec::new();
            let mut render = |member: &ArMember, name: &[u8]| {
                if table {
                    let name = if thin { &member.name } else { name };
                    if opts.verbose {
                        out.extend_from_slice(&format_ar_verbose_prefix(member));
                    }
                    push_bytes!(out, prefix, name, b'\n');
                } else {
                    if opts.verbose {
                        push_bytes!(out, b"\n<", name, b">\n\n");
                    }
                    out.extend_from_slice(&member.data);
                }
            };
            if file_operands.is_empty() {
                for member in &archive.members {
                    render(member, &member.name);
                }
            } else {
                // Listing consumes successive matches. Printing always selects the first.
                let mut matched = vec![false; if table { archive.members.len() } else { 0 }];
                for &req in file_operands {
                    let needle = basename_bytes(req);
                    if let Some((i, member)) = archive.members.iter().enumerate()
                        .find(|(i, m)| {
                            let selected = if thin && opts.full_paths {
                                req.strip_prefix(prefix) == Some(&*m.name)
                            } else if thin {
                                basename_bytes(&m.name) == needle
                            } else {
                                m.name == needle
                            };
                            selected && !matched.get(*i).copied().unwrap_or(false)
                        })
                    {
                        if table { matched[i] = true; }
                        render(member, req);
                    } else {
                        missing_ar_member(sys, if thin { b"" } else { program_name }, req);
                        if !thin { exit_code = 1; }
                    }
                }
            }
            return write_stdout_checked(sys, program_name, &out, 1).err().unwrap_or(exit_code);
        }
        ArOp::Extract => {
            let max_name = sys.statfs_namelen(b".").unwrap_or(255);
            let mut to_extract: Vec<(&ArMember, &[u8])> = Vec::new();
            if file_operands.is_empty() {
                for m in &archive.members {
                    to_extract.push((m, &m.name));
                }
            } else {
                for &req in file_operands {
                    let needle = basename_bytes(req);
                    if let Some(m) = archive.members.iter().find(|m| m.name == needle) {
                        to_extract.push((m, req));
                    } else {
                        missing_ar_member(sys, program_name, req);
                        exit_code = 1;
                    }
                }
            }

            let mut out = Vec::new();
            for (m, display_name) in to_extract {
                let mut target_name = &*m.name;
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
                        target_name = &target_name[..max_name];
                    } else {
                        emit_diag(sys, program_name, None, b"filename too long");
                        exit_code = 1;
                        continue;
                    }
                }
                match write_all_file_mode(
                    sys,
                    target_name,
                    &m.data,
                    m.mode & 0o777,
                    opts.no_overwrite,
                ) {
                    Ok(()) => {
                        if opts.verbose {
                            push_bytes!(out, b"x - ", display_name, b'\n');
                        }
                    }
                    Err(errno) => {
                        emit_diag(sys, program_name, Some(errno), target_name);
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
                    .position(|m| m.name == needle)
                {
                    archive.members.remove(idx);
                    if opts.verbose {
                        push_bytes!(out, b"d - ", req, b'\n');
                    }
                }
            }
            if !out.is_empty() {
                if let Err(rc) = write_stdout_checked(sys, program_name, &out, 1) {
                    return rc;
                }
            }
        }
        ArOp::QuickAppend | ArOp::Replace => {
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
                let raw_mode = if st.mode == 0 { 0o100644 } else { st.mode };
                let (mtime, uid, gid, mode) = if opts.deterministic.unwrap_or(false) {
                    (0, 0, 0, if raw_mode & 0o111 != 0 { 0o100755 } else { 0o100644 })
                } else {
                    (st.mtime_sec, st.uid, st.gid, raw_mode)
                };
                let member = ArMember {
                    size: data.len(),
                    name: Cow::Borrowed(basename_bytes(req)),
                    mtime,
                    uid,
                    gid,
                    mode,
                    data: Cow::Owned(data),
                };
                let action = if op == ArOp::QuickAppend {
                    archive.members.push(member);
                    b"a - "
                } else if let Some(existing) = archive.members.iter_mut().find(|m| m.name == member.name) {
                    if opts.update_newer && member.mtime < existing.mtime {
                        continue;
                    }
                    *existing = member;
                    b"r - "
                } else {
                    to_insert.push(member);
                    b"a - "
                };
                if opts.verbose {
                    push_bytes!(out, action, req, b'\n');
                }
            }

            if !to_insert.is_empty()
                && let Err(msg) = place_ar_members(&mut archive.members, to_insert, posname, opts.pos_mode)
            {
                emit_diag(sys, program_name, None, msg);
                return 1;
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
                    .position(|m| m.name == needle)
                {
                    moved.push(archive.members.remove(idx));
                } else {
                    missing_ar_member(sys, program_name, req);
                    return 1;
                }
            }
            if let Err(msg) = place_ar_members(&mut archive.members, moved, posname, opts.pos_mode) {
                emit_diag(sys, program_name, None, msg);
                return 1;
            }
        }
        ArOp::SymtabOnly => {} // The common writer below rebuilds the index.
    }

    let encoded = match build_ar_archive(&archive.members, opts.symtab != Some(false), None) {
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

/// `ranlib` — generate an index to speed access to archives (`ar -s`).
pub fn run_ranlib(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut deterministic = false;
    let mut archives: Vec<&[u8]> = Vec::new();
    let mut saw_dashdash = false;
    let mut i = 0usize;

    while i < args.len() {
        let arg = args[i];
        i += 1;
        if saw_dashdash {
            archives.push(arg);
            continue;
        }
        if arg == b"--" {
            saw_dashdash = true;
            continue;
        }
        if arg == b"--help" || arg == b"-h" || arg == b"-H" {
            let msg = b"Usage: ranlib [-DhUtvV] [--plugin <name>] archive...\n";
            return match write_stdout_checked(sys, program_name, msg, 1) {
                Ok(()) => 0,
                Err(rc) => rc,
            };
        }
        if arg == b"--version" || arg == b"-v" || arg == b"-V" {
            let msg = b"ranlib (rustbox) 1.0\n";
            return match write_stdout_checked(sys, program_name, msg, 1) {
                Ok(()) => 0,
                Err(rc) => rc,
            };
        }
        if arg == b"--plugin" {
            if i < args.len() {
                i += 1;
            }
            continue;
        }
        if arg.starts_with(b"--plugin=") {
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
                match ch {
                    b'D' => deterministic = true,
                    b'U' => deterministic = false,
                    b't' => {}
                    b'h' | b'H' => {
                        let msg = b"Usage: ranlib [-DhUtvV] [--plugin <name>] archive...\n";
                        return match write_stdout_checked(sys, program_name, msg, 1) {
                            Ok(()) => 0,
                            Err(rc) => rc,
                        };
                    }
                    b'v' | b'V' => {
                        let msg = b"ranlib (rustbox) 1.0\n";
                        return match write_stdout_checked(sys, program_name, msg, 1) {
                            Ok(()) => 0,
                            Err(rc) => rc,
                        };
                    }
                    other => {
                        let msg = format!("invalid option -- '{}'", other as char);
                        emit_diag(sys, program_name, None, msg.as_bytes());
                        return 1;
                    }
                }
            }
        } else {
            archives.push(arg);
        }
    }

    if archives.is_empty() {
        emit_diag(sys, program_name, None, b"missing archive operand");
        return 1;
    }

    let flag: &[u8] = if deterministic { b"-sD" } else { b"-s" };
    let mut rc = 0i32;
    for arch in archives {
        let r = run_ar(program_name, &[flag, arch], sys);
        if r != 0 {
            rc = r;
        }
    }
    rc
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

fn classify_elf_symbol<'a>(obj: &'a ElfObject, sym: &ElfSymbol<'_>) -> (u8, &'a [u8]) {
    let bind = sym.st_info >> 4;
    let stype = sym.st_info & 0xf;

    if sym.st_shndx == SHN_UNDEF {
        let ch = if bind == STB_WEAK {
            if stype == STT_OBJECT { b'v' } else { b'w' }
        } else {
            b'U'
        };
        return (ch, b"*UND*");
    }

    let section = obj.sections.get(sym.st_shndx as usize);
    if matches!(bind, STB_GNU_UNIQUE | STB_WEAK) {
        let ch = if bind == STB_GNU_UNIQUE { b'u' } else if stype == STT_OBJECT { b'V' } else { b'W' };
        return (ch, section.map_or(&[], |s| s.name));
    }

    let is_global = bind != STB_LOCAL;
    let apply_case = |upper: u8| -> u8 {
        if is_global { upper } else { upper.to_ascii_lowercase() }
    };

    if sym.st_shndx == SHN_ABS {
        return (apply_case(b'A'), b"*ABS*");
    }
    if sym.st_shndx == SHN_COMMON {
        return (apply_case(b'C'), b"*COM*");
    }

    let Some(sec) = section else {
        return (b'?', &[]);
    };

    if stype == STT_GNU_IFUNC {
        return (b'i', sec.name);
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

    (ch, sec.name)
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

const MIN_NM_OUTPUT_BUDGET: usize = 2 * 1024 * 1024;
const MAX_NM_OUTPUT_BUDGET: usize = 32 * 1024 * 1024;

fn nm_output_budget_for_input(input_len: usize) -> usize {
    input_len
        .saturating_mul(32)
        .clamp(MIN_NM_OUTPUT_BUDGET, MAX_NM_OUTPUT_BUDGET)
}

#[allow(clippy::too_many_arguments)]
fn format_nm_object(
    data: &[u8],
    file_label: &[u8],
    member_label: Option<&[u8]>,
    show_header: bool,
    opts: &NmOpts,
    out: &mut Vec<u8>,
    max_out_bytes: usize,
    stderr_msgs: &mut Vec<u8>,
    program_name: &[u8],
) -> bool {
    let Some(obj) = parse_elf(data) else {
        let mut msg = file_label.to_vec();
        if let Some(mem) = member_label {
            push_bytes!(msg, b':', mem);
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
            push_bytes!(msg, b':', mem);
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

    let mut order: Vec<usize> = (1..syms.len()).filter(|&i| {
        let sym = &syms[i];
        let bind = sym.st_info >> 4;
        !matches!(sym.st_info & 0xf, STT_SECTION | STT_FILE)
            && !sym.name.is_empty()
            && (!opts.undefined_only || sym.st_shndx == SHN_UNDEF)
            && (!opts.external_only || bind != STB_LOCAL)
            && (!opts.externals_and_statics || matches!(bind, STB_GLOBAL | STB_WEAK | STB_GNU_UNIQUE | STB_LOCAL))
    }).collect();

    if order.is_empty() {
        let mut msg = file_label.to_vec();
        if let Some(mem) = member_label {
            push_bytes!(msg, b':', mem);
        }
        msg.extend_from_slice(b": no symbols");
        stderr_msgs.extend_from_slice(&format_error(program_name, None, &msg));
        return true;
    }

    if !opts.no_sort {
        rustbox_core::sort_indices_by(&mut order, &mut |&i, &j| {
            let (a, b) = (&syms[i], &syms[j]);
            let ord = if opts.numeric_sort {
                a.st_value.cmp(&b.st_value).then_with(|| a.name.cmp(b.name))
            } else {
                a.name.cmp(b.name).then_with(|| a.st_value.cmp(&b.st_value))
            };
            if opts.reverse_sort {
                ord.reverse()
            } else {
                ord
            }
        });
    } else if opts.reverse_sort {
        order.reverse();
    }

    if show_header && !opts.print_file_name && opts.format != NmFormat::Posix {
        push_bytes!(out, b'\n', member_label.unwrap_or(file_label), b":\n");
    }

    if opts.format == NmFormat::Sysv {
        push_bytes!(out, b"\n\nSymbols from ", file_label);
        if let Some(mem) = member_label {
            push_bytes!(out, b'[', mem, b']');
        }
        out.extend_from_slice(b":\n\n");
        out.extend_from_slice(
            b"Name                  Value           Class        Type         Size             Line  Section\n\n",
        );
    }

    let addr_width = nm_radix_width(obj.header.class, opts.radix);

    for i in order {
        let sym = &syms[i];
        let (sym_char, section_name) = classify_elf_symbol(&obj, sym);
        let is_undefined = sym.st_shndx == SHN_UNDEF;
        let est_line = file_label
            .len()
            .saturating_add(member_label.map_or(0, <[u8]>::len))
            .saturating_add(sym.name.len())
            .saturating_add(section_name.len())
            .saturating_add(96);
        if out.len().saturating_add(est_line) > max_out_bytes {
            out.clear();
            let mut msg = file_label.to_vec();
            msg.extend_from_slice(b": symbol listing exceeds maximum output budget");
            stderr_msgs.extend_from_slice(&format_error(program_name, None, &msg));
            return false;
        }
        if opts.print_file_name {
            match opts.format {
                NmFormat::Posix => {
                    out.extend_from_slice(file_label);
                    if let Some(mem) = member_label {
                        push_bytes!(out, b'[', mem, b']');
                    }
                    out.extend_from_slice(b": ");
                }
                _ => {
                    push_bytes!(out, file_label, b':');
                    if let Some(mem) = member_label {
                        push_bytes!(out, mem, b':');
                    }
                }
            }
        }

        match opts.format {
            NmFormat::Bsd => {
                if is_undefined {
                    for _ in 0..addr_width {
                        out.push(b' ');
                    }
                } else {
                    push_nm_value(out, sym.st_value, opts.radix, addr_width);
                }
                out.push(b' ');
                out.push(sym_char);
                push_bytes!(out, b' ', sym.name, b'\n');
            }
            NmFormat::Posix => {
                push_bytes!(out, sym.name, b' ');
                out.push(sym_char);
                if !is_undefined {
                    out.push(b' ');
                    push_nm_value(out, sym.st_value, opts.radix, 0);
                    out.push(b' ');
                    push_nm_value(out, sym.st_size, opts.radix, 0);
                }
                out.push(b'\n');
            }
            NmFormat::Sysv => {
                out.extend_from_slice(sym.name);
                for _ in sym.name.len()..20 {
                    out.push(b' ');
                }
                out.push(b'|');
                if is_undefined {
                    for _ in 0..addr_width {
                        out.push(b' ');
                    }
                } else {
                    push_nm_value(out, sym.st_value, opts.radix, addr_width);
                }
                push_bytes!(out, b'|', b' ', b' ');
                out.push(sym_char);
                out.extend_from_slice(b"  |");
                let bstr = sysv_bind_str(sym.st_info >> 4);
                out.extend_from_slice(bstr);
                for _ in bstr.len()..7 {
                    out.push(b' ');
                }
                out.push(b'|');
                let tstr = rustbox_core::elf::symbol_type_name(sym.st_info & 0xf, true).unwrap_or("UNKNOWN").as_bytes();
                out.extend_from_slice(tstr);
                for _ in tstr.len()..8 {
                    out.push(b' ');
                }
                out.push(b'|');
                if is_undefined {
                    for _ in 0..addr_width {
                        out.push(b' ');
                    }
                } else {
                    push_nm_value(out, sym.st_size, opts.radix, addr_width);
                }
                push_bytes!(out, b"|     |", section_name, b'\n');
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
                if arg == b"--plugin" {
                    if i < args.len() {
                        i += 1;
                    }
                    continue;
                }
                if arg.starts_with(b"--plugin=") {
                    continue;
                }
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

        let max_out_bytes = nm_output_budget_for_input(data.len());
        if data.get(0..8) == Some(AR_MAGIC.as_slice()) {
            match parse_ar_archive(&data) {
                Ok(ar) => {
                    let mut aborted_budget = false;
                    if opts.print_armap && !ar.symtab.is_empty() {
                        out.extend_from_slice(b"\nArchive index:\n");
                        for ent in &ar.symtab {
                            if out.len().saturating_add(ent.name.len() + 32) > max_out_bytes {
                                out.clear();
                                let mut msg = path.to_vec();
                                msg.extend_from_slice(b": symbol listing exceeds maximum output budget");
                                err_out.extend_from_slice(&format_error(program_name, None, &msg));
                                exit_code = 1;
                                aborted_budget = true;
                                break;
                            }
                            push_bytes!(out, ent.name, b" at offset ");
                            out.extend_from_slice(NumRadix::Dec.digits(u64::from(ent.offset), &mut [0; 22]));
                            out.push(b'\n');
                        }
                    }
                    if !aborted_budget {
                        for m in &ar.members {
                            let prev_len = out.len();
                            if !format_nm_object(
                                &m.data,
                                path,
                                Some(&*m.name),
                                true,
                                &opts,
                                &mut out,
                                max_out_bytes,
                                &mut err_out,
                                program_name,
                            ) {
                                exit_code = 1;
                                if out.is_empty() && prev_len > 0 {
                                    break;
                                }
                            }
                        }
                    }
                }
                Err(msg) => {
                    let mut full = path.to_vec();
                    push_bytes!(full, b": ", msg);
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
            max_out_bytes,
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
                    out.extend_from_slice(radix.digits(off, &mut [0; 22]));
                    out.push(b' ');
                }
                push_bytes!(out, &slice[start..i], b'\n');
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
                let max_scan = data.len().saturating_mul(4).clamp(256 * 1024, 64 * 1024 * 1024);
                let mut scanned = 0usize;
                for sec in &obj.sections {
                    if (sec.sh_flags & SHF_ALLOC) != 0 && sec.sh_type != SHT_NOBITS {
                        if let Some(bytes) = section_bytes(data, sec) {
                            scanned = scanned.saturating_add(bytes.len());
                            if scanned > max_scan {
                                break;
                            }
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
                if arg == b"--plugin" {
                    if i < args.len() {
                        i += 1;
                    }
                    continue;
                }
                if arg.starts_with(b"--plugin=") {
                    continue;
                }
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

fn relocation_layout(header: &ElfHeader, kind: u32) -> (usize, u32, usize) {
    let addend = usize::from(kind == SHT_RELA);
    if header.class.is_64() {
        // MIPS64 stores the symbol as a separate word before the type bytes.
        let offset = if header.endian.is_little() && header.e_machine != 8 { 12 } else { 8 };
        (offset, 0, (2 + addend) * 8)
    } else {
        (4, 8, (2 + addend) * 4)
    }
}

fn elf_records<'a>(data: &'a [u8], sec: &ElfSection, minimum: usize) -> Option<core::slice::ChunksExact<'a, u8>> {
    let stride = usize::try_from(sec.sh_entsize).ok()?;
    if stride < minimum { return None; }
    let records = section_bytes(data, sec)?.chunks_exact(stride);
    records.remainder().is_empty().then_some(records)
}

fn addrsig_index(bytes: &mut &[u8]) -> Option<u32> {
    let mut value = 0;
    for shift in (0..32).step_by(7) {
        let (byte, rest) = bytes.split_first()?;
        *bytes = rest;
        if shift == 28 && *byte > 15 { return None; }
        value |= u32::from(*byte & 127) << shift;
        if *byte < 128 { return Some(value); }
    }
    None
}

struct LocalSymbols {
    table: usize,
    indices: Vec<u32>,
    first_global: u32,
}

impl LocalSymbols {
    const REMOVED: u32 = u32::MAX;

    fn collect(data: &[u8], obj: &ElfObject, table: usize, sections: &[Option<u32>]) -> Option<Self> {
        let header = &obj.header;
        let (sym_size, info) = if header.class.is_64() { (24, 4) } else { (16, 12) };
        let symtab = &obj.sections[table];
        let symbols = elf_records(data, symtab, sym_size)?;
        let strings = section_bytes(data, obj.sections.get(symtab.sh_link as usize)?)?;
        let mut indices = vec![Self::REMOVED; symbols.len()];
        let mut preserve_indices = false;
        for (i, sec) in obj.sections.iter().enumerate() {
            if sections[i].is_none() || sec.sh_link as usize != table { continue; }
            match sec.sh_type {
                SHT_REL | SHT_RELA => {
                    let (offset, shift, size) = relocation_layout(header, sec.sh_type);
                    for rel in elf_records(data, sec, size)? {
                        let symbol = read_u32(rel, offset, header.endian)? >> shift;
                        *indices.get_mut(symbol as usize)? = 0;
                    }
                }
                SHT_GROUP => *indices.get_mut(sec.sh_info as usize)? = 0,
                SHT_LLVM_ADDRSIG => {
                    let mut bytes = section_bytes(data, sec)?;
                    while !bytes.is_empty() {
                        *indices.get_mut(addrsig_index(&mut bytes)? as usize)? = 0;
                    }
                }
                SHT_SYMTAB_SHNDX => {}
                _ => preserve_indices = true,
            }
        }
        let mut count = 0u32;
        let mut first_global = 0;
        for (i, (entry, index)) in symbols.zip(&mut indices).enumerate() {
            let local = entry[info] >> 4 == STB_LOCAL;
            let section = usize::from(read_u16(entry, info + 2, header.endian)?);
            let mapping = if header.e_machine == 183 && sections.get(section).is_some_and(Option::is_some) {
                let name = strings.get(read_u32(entry, 0, header.endian)? as usize..)?;
                matches!(name, [b'$', b'x' | b'd', 0 | b'.', ..])
            } else { false };
            if i == 0 || !local || *index == 0 || entry[info] == STT_FILE || mapping || preserve_indices {
                *index = count;
                count = count.checked_add(1)?;
                first_global += u32::from(local);
            }
        }
        Some(Self { table, indices, first_global })
    }

    fn lookup(&self, index: u32) -> Option<u32> {
        self.indices.get(index as usize).copied().filter(|&x| x != Self::REMOVED)
    }

    fn rewrite(&self, data: &[u8], header: &ElfHeader, i: usize, sections: &[Option<u32>], sec: &mut ElfSection) -> Option<Option<Vec<u8>>> {
        let endian = header.endian;
        let mut out = Vec::new();
        if i == self.table {
            let (size, shndx) = if header.class.is_64() { (24, 6) } else { (16, 14) };
            for (entry, &index) in elf_records(data, sec, size)?.zip(&self.indices) {
                if index == Self::REMOVED { continue; }
                let off = out.len();
                out.extend_from_slice(entry);
                let section = read_u16(entry, shndx, endian)?;
                if section < 0xff00 {
                    let mapped = sections.get(usize::from(section))?.unwrap_or(0);
                    write_u16(&mut out, off + shndx, u16::try_from(mapped).ok()?, endian)?;
                }
            }
            sec.sh_info = self.first_global;
        } else if sec.sh_link as usize == self.table {
            match sec.sh_type {
                SHT_REL | SHT_RELA => {
                    let (offset, shift, size) = relocation_layout(header, sec.sh_type);
                    for entry in elf_records(data, sec, size)? {
                        let word = read_u32(entry, offset, endian)?;
                        let index = self.lookup(word >> shift)?;
                        let off = out.len();
                        out.extend_from_slice(entry);
                        write_u32(&mut out, off + offset, (index << shift) | (word & ((1 << shift) - 1)), endian)?;
                    }
                }
                SHT_GROUP => {
                    sec.sh_info = self.lookup(sec.sh_info)?;
                    let mut words = elf_records(data, sec, 4)?;
                    out.extend_from_slice(words.next()?);
                    for word in words {
                        if let Some(index) = sections.get(read_u32(word, 0, endian)? as usize)? {
                            let off = out.len();
                            out.extend_from_slice(word);
                            write_u32(&mut out, off, *index, endian)?;
                        }
                    }
                }
                SHT_SYMTAB_SHNDX => {
                    let words = elf_records(data, sec, 4)?;
                    if words.len() != self.indices.len() { return None; }
                    for (entry, &symbol) in words.zip(&self.indices) {
                        if symbol == Self::REMOVED { continue; }
                        let index = sections.get(read_u32(entry, 0, endian)? as usize)?.unwrap_or(0);
                        let off = out.len();
                        out.extend_from_slice(entry);
                        write_u32(&mut out, off, index, endian)?;
                    }
                }
                SHT_LLVM_ADDRSIG => {
                    let mut bytes = section_bytes(data, sec)?;
                    while !bytes.is_empty() {
                        let mut symbol = self.lookup(addrsig_index(&mut bytes)?)?;
                        while symbol >= 128 {
                            out.push(symbol as u8 | 128);
                            symbol >>= 7;
                        }
                        out.push(symbol as u8);
                    }
                }
                _ => return Some(None),
            }
        } else {
            return Some(None);
        }
        Some(Some(out))
    }
}

fn strip_elf_bytes(data: &[u8], mode: StripMode) -> Result<Vec<u8>, &'static [u8]> {
    let mut obj = parse_elf(data).ok_or(b"file format not recognized".as_slice())?;
    let class = obj.header.class;
    let endian = obj.header.endian;

    if obj.sections.is_empty() {
        return Ok(data.to_vec());
    }

    let mut old_to_new = vec![Some(0u32); obj.sections.len()];
    for (i, sec) in obj.sections.iter().enumerate() {
        if mode == StripMode::All && sec.sh_type == SHT_SYMTAB {
            let j = sec.sh_link as usize;
            if j != obj.shstrndx && let Some(strings) = obj.sections.get(j)
                && j != 0 && strings.sh_type == SHT_STRTAB && strings.sh_flags & SHF_ALLOC == 0
            {
                old_to_new[j] = None;
            }
        }
        if i == 0 || i == obj.shstrndx || sec.sh_type == SHT_NULL || sec.sh_flags & SHF_ALLOC != 0 {
            continue;
        }
        if is_debug_section_name(sec.name) || (mode == StripMode::All
            && (matches!(sec.sh_type, SHT_SYMTAB | SHT_SYMTAB_SHNDX)
                || (sec.sh_type == SHT_STRTAB && sec.name == b".strtab")))
        {
            old_to_new[i] = None;
        }
    }
    for (i, sec) in obj.sections.iter().enumerate() {
        if matches!(sec.sh_type, SHT_REL | SHT_RELA) && sec.sh_flags & SHF_ALLOC == 0
            && old_to_new.get(sec.sh_info as usize) == Some(&None)
        {
            old_to_new[i] = None;
        }
    }
    let mut kept = 0u32;
    for index in old_to_new.iter_mut().flatten() {
        *index = kept;
        kept = kept.checked_add(1).ok_or(b"too many sections".as_slice())?;
    }

    let invalid_symbols = b"invalid ELF symbol references".as_slice();
    let mut local_symbols = None;
    if mode == StripMode::DiscardLocals {
        for (i, sec) in obj.sections.iter().enumerate() {
            if sec.sh_type == SHT_SYMTAB && old_to_new[i].is_some() {
                if local_symbols.is_some() { return Err(b"multiple static symbol tables"); }
                local_symbols = Some(LocalSymbols::collect(data, &obj, i, &old_to_new).ok_or(invalid_symbols)?);
            }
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

    for sec in &obj.sections {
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
    for (old_idx, sec) in obj.sections.iter_mut().enumerate() {
        if old_to_new[old_idx].is_none() { continue; }
        let rewritten = match &local_symbols {
            Some(symbols) => symbols.rewrite(data, &obj.header, old_idx, &old_to_new, sec).ok_or(invalid_symbols)?,
            None => None,
        };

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
            continue;
        }

        if sec.sh_type == SHT_NOBITS {
            if (sec.sh_flags & SHF_ALLOC) == 0 {
                sec.sh_offset = out.len() as u64;
            }
            continue;
        }

        let orig_off = usize::try_from(sec.sh_offset).map_err(|_| b"offset overflow".as_slice())?;
        let orig_size = usize::try_from(sec.sh_size).map_err(|_| b"size overflow".as_slice())?;
        let orig_end = orig_off
            .checked_add(orig_size)
            .ok_or(b"section range overflow".as_slice())?;

        if (sec.sh_flags & SHF_ALLOC) != 0 || (orig_end <= preserved_end && rewritten.is_none()) {
            if let Some(bytes) = rewritten {
                out.get_mut(orig_off..orig_end).and_then(|dst| dst.get_mut(..bytes.len()))
                    .ok_or(invalid_symbols)?.copy_from_slice(&bytes);
                sec.sh_size = bytes.len() as u64;
            }
        } else {
            let max_out_bytes = data.len().saturating_mul(4).clamp(256 * 1024, 64 * 1024 * 1024);
            let bytes = match &rewritten {
                Some(bytes) => bytes.as_slice(),
                None => data.get(orig_off..orig_end).ok_or(b"truncated ELF section".as_slice())?,
            };
            sec.sh_size = bytes.len() as u64;
            let align = usize::try_from(sec.sh_addralign)
                .ok()
                .unwrap_or(1)
                .clamp(1, 16);
            let aligned = align_up(out.len(), align).ok_or(b"ELF offset overflow".as_slice())?;
            if aligned.saturating_add(bytes.len()) > max_out_bytes {
                return Err(b"ELF section layout exceeds maximum size budget");
            }
            out.resize(aligned, 0);
            sec.sh_offset = out.len() as u64;
            out.extend_from_slice(bytes);
        }
    }

    let sh_align = match class {
        ElfClass::Elf32 => 4,
        ElfClass::Elf64 => 8,
    };
    let shoff_usize = align_up(out.len(), sh_align).ok_or(b"ELF offset overflow".as_slice())?;
    out.resize(shoff_usize, 0);

    for (sec, index) in obj.sections.iter().zip(&old_to_new) {
        if index.is_some() { write_elf_section_header(&mut out, sec, class, endian); }
    }

    let new_shnum_u16 = u16::try_from(kept)
        .map_err(|_| b"too many sections for ELF header".as_slice())?;
    let new_shstrndx_u16 = if obj.shstrndx < old_to_new.len() {
        old_to_new[obj.shstrndx]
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
                if arg == b"--plugin" {
                    if i < args.len() {
                        i += 1;
                    }
                    continue;
                }
                if arg.starts_with(b"--plugin=") {
                    continue;
                }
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
                                Ok(new_m) => m.data = Cow::Owned(new_m),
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
                    match build_ar_archive(&ar.members, mode != StripMode::All, None) {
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
                    push_bytes!(full, b": ", msg);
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
// Unit tests (no_std + alloc only)
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    const SHT_PROGBITS: u32 = 1;
    use rustbox_sys::mock::MockSys;
    use rustbox_sys::FileStat;

    #[derive(Default)]
    struct BintoolsTestSys {
        mock: MockSys,
        utimens_calls: Vec<(Vec<u8>, Option<[(i64, i64); 2]>)>,
    }

    impl rustbox_sys::SysOverride for BintoolsTestSys {
        fn inner_sys(&self) -> &dyn Sys { &self.mock }
        fn inner_sys_mut(&mut self) -> &mut dyn Sys { &mut self.mock }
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
        push_bytes!(out,
            &sh_name.to_le_bytes(), &sh_type.to_le_bytes(), &sh_flags.to_le_bytes(),
            &sh_addr.to_le_bytes(), &sh_offset.to_le_bytes(), &sh_size.to_le_bytes(),
            &sh_link.to_le_bytes(), &sh_info.to_le_bytes(), &sh_addralign.to_le_bytes(),
            &sh_entsize.to_le_bytes()
        );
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
        push_bytes!(out, &st_shndx.to_le_bytes(), &st_value.to_le_bytes(), &st_size.to_le_bytes());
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
        assert_eq!(parsed.members[0].name.as_ref(), b"alpha.o");
        assert_eq!(parsed.members[1].name.as_ref(), b"very_long_member_name_beta.o");
        assert!(parsed.symtab.iter().any(|e| e.name == b"alpha_func"));
        assert!(parsed
            .symtab
            .iter()
            .any(|e| e.name == b"beta_very_long_object_symbol"));

        // 2. ar -t libtest.a
        sys.mock.stdout.clear();
        assert_eq!(run_ar(b"ar", &[b"-t", b"libtest.a"], &mut sys.mock), 0);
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
        push_bytes!(payload, fname, content);
        push_ar_header(&mut bsd_ar, b"#1/24", 100, 0, 0, 0o100644, payload.len());
        bsd_ar.extend_from_slice(&payload);

        let parsed = parse_ar_archive(&bsd_ar).unwrap();
        assert_eq!(parsed.members.len(), 1);
        assert_eq!(parsed.members[0].name.as_ref(), fname);
        assert_eq!(parsed.members[0].data.as_ref(), content);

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
    fn malformed_elf_and_ar_no_panic() {
        let mut sys = BintoolsTestSys::default();
        sys.mock.files.insert(b"bad.o".to_vec(), b"\x7fELF\x02\x01\x01\x00truncated".to_vec());
        assert_eq!(run_nm(b"nm", &[b"bad.o"], &mut sys), 1);
        assert_eq!(run_strip(b"strip", &[b"bad.o"], &mut sys), 1);
        assert_eq!(run_strings(b"strings", &[b"bad.o"], &mut sys), 0);

        sys.mock.files.insert(b"bad.a".to_vec(), b"!<arch>\ngarbage_header".to_vec());
        assert_eq!(run_ar(b"ar", &[b"-t", b"bad.a"], &mut sys.mock), 1);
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
        push_bytes!(img, &[0u8; 16], &1u32.to_be_bytes(), &0x1000u32.to_be_bytes(), &4u32.to_be_bytes());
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
            push_bytes!(out,
                &name.to_be_bytes(), &ty.to_be_bytes(), &fl.to_be_bytes(), &0u32.to_be_bytes(),
                &off.to_be_bytes(), &sz.to_be_bytes(), &link.to_be_bytes(), &0u32.to_be_bytes(),
                &4u32.to_be_bytes(), &entsz.to_be_bytes()
            );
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
        assert_eq!(run_ar(b"ar", &[b"-t", b"lib.a"], &mut sys.mock), 0);
        let mut expected_list = b"c.txt\na.txt\n".to_vec();
        push_bytes!(expected_list, &raw_name, b'\n');
        assert_eq!(sys.mock.stdout, expected_list);

        // Extract with -C fails because a.txt already exists
        assert_eq!(run_ar(b"ar", &[b"-x", b"-C", b"lib.a", b"a.txt"], &mut sys), 1);
        // Extract without -C overwrites
        sys.mock.files.remove(b"a.txt".as_slice());
        assert_eq!(run_ar(b"ar", &[b"-x", b"lib.a", b"a.txt"], &mut sys), 0);
        assert_eq!(sys.mock.files.get(b"a.txt".as_slice()), Some(&b"AAA".to_vec()));
    }

    #[test]
    fn f04_ar_gnu_longname_amplification_rejected_across_ar_nm_strip() {
        let mut table = vec![b'a'; MAX_PATH_BYTES];
        table.extend_from_slice(b"/\n");
        let name = decode_gnu_longname(&table, 0).unwrap();
        assert_eq!(name.len(), MAX_PATH_BYTES);
        assert_eq!(name.as_ptr(), table.as_ptr());
        assert_eq!(decode_gnu_longname(b"subdir/raw_\xff.o/\nnext.o/\n", 0), Ok(b"subdir/raw_\xff.o".as_slice()));
        assert!(decode_gnu_longname(b"", 0).is_err(), "empty // table must reject /0");
        assert!(decode_gnu_longname(&table, table.len()).is_err(), "off == table.len() must fail");
        assert!(decode_gnu_longname(&table, table.len() + 1).is_err());
        // Case 1: Single oversized (> MAX_PATH_BYTES) GNU `//` longname entry referenced repeatedly
        let mut oversized = Vec::new();
        oversized.extend_from_slice(AR_MAGIC);
        let mut huge_name = vec![b'a'; 32 * 1024];
        huge_name.extend_from_slice(b"/\n");
        push_ar_header(&mut oversized, b"//", 0, 0, 0, 0, huge_name.len());
        oversized.extend_from_slice(&huge_name);
        for _ in 0..100 {
            push_ar_header(&mut oversized, b"/0", 0, 0, 0, 0o100644, 0);
        }
        assert!(parse_ar_archive(&oversized).is_err());

        // Case 2: Under-MAX_PATH_BYTES (3500-byte) longname referenced 1000 times (~3.5 MiB from ~64 KiB)
        let mut repeated = Vec::new();
        repeated.extend_from_slice(AR_MAGIC);
        let mut name_3500 = vec![b'b'; 3500];
        name_3500.extend_from_slice(b"/\n");
        push_ar_header(&mut repeated, b"//", 0, 0, 0, 0, name_3500.len());
        repeated.extend_from_slice(&name_3500);
        for _ in 0..1000 {
            push_ar_header(&mut repeated, b"/0", 0, 0, 0, 0o100644, 0);
        }
        assert!(parse_ar_archive(&repeated).is_err());

        // Case 3: Distinct overlapping offsets /0, /1, ..., /999 into a 4000-byte longname
        let mut overlapping = Vec::new();
        overlapping.extend_from_slice(AR_MAGIC);
        let mut name_4000 = vec![b'c'; 4000];
        name_4000.extend_from_slice(b"/\n");
        push_ar_header(&mut overlapping, b"//", 0, 0, 0, 0, name_4000.len());
        overlapping.extend_from_slice(&name_4000);
        for off in 0..1000usize {
            let tag = format!("/{off}");
            push_ar_header(&mut overlapping, tag.as_bytes(), 0, 0, 0, 0o100644, 0);
        }
        assert!(parse_ar_archive(&overlapping).is_err());

        // Verify ar -t, nm, and strip all fail cleanly on the bomb archive without amplifying output
        let mut sys = BintoolsTestSys::default();
        sys.mock.files.insert(b"bomb.a".to_vec(), repeated);
        assert_eq!(run_ar(b"ar", &[b"-t", b"bomb.a"], &mut sys.mock), 1);
        assert!(sys.mock.stdout.is_empty());
        sys.mock.stderr.clear();
        assert_eq!(run_nm(b"nm", &[b"bomb.a"], &mut sys), 1);
        assert!(sys.mock.stdout.is_empty());
        sys.mock.stderr.clear();
        assert_eq!(run_strip(b"strip", &[b"bomb.a"], &mut sys), 1);
        assert!(!sys.mock.stderr.is_empty());

        // Case 4: `nm -A` longname x symbol-count stdout amplification bomb (14 KiB archive -> >2.4 MiB stdout)
        let mut obj = vec![0u8; 52];
        obj[0..4].copy_from_slice(ELF_MAGIC);
        obj[4] = ELFCLASS32;
        obj[5] = 1; // ELFDATA2LSB
        obj[6] = 1;
        obj[16..18].copy_from_slice(&1u16.to_le_bytes()); // ET_REL
        obj[18..20].copy_from_slice(&3u16.to_le_bytes()); // EM_386
        obj[20..24].copy_from_slice(&1u32.to_le_bytes());
        obj[40..42].copy_from_slice(&52u16.to_le_bytes());
        obj[46..48].copy_from_slice(&40u16.to_le_bytes());
        obj[48..50].copy_from_slice(&5u16.to_le_bytes());
        obj[50..52].copy_from_slice(&4u16.to_le_bytes());
        let text_off = obj.len() as u32;
        obj.extend_from_slice(b"\xc3\x00\x00\x00");
        let str_off = obj.len() as u32;
        obj.extend_from_slice(b"\0s\0\0");
        let sym_off = obj.len() as u32;
        obj.extend_from_slice(&[0u8; 16]); // STN_UNDEF
        for k in 0..600u32 {
            obj.extend_from_slice(&1u32.to_le_bytes()); // st_name = "s"
            obj.extend_from_slice(&k.to_le_bytes());
            obj.extend_from_slice(&1u32.to_le_bytes());
            obj.push((STB_GLOBAL << 4) | 2);
            obj.push(0);
            obj.extend_from_slice(&1u16.to_le_bytes()); // .text
        }
        let sym_sz = (601 * 16) as u32;
        let shstr = b"\0.text\0.symtab\0.strtab\0.shstrtab\0";
        let shstr_off = obj.len() as u32;
        obj.extend_from_slice(shstr);
        while obj.len() % 4 != 0 {
            obj.push(0);
        }
        let shoff = obj.len() as u32;
        obj[32..36].copy_from_slice(&shoff.to_le_bytes());
        let push_sh = |dst: &mut Vec<u8>, name: u32, ty: u32, flg: u32, off: u32, sz: u32, lnk: u32, esz: u32| {
            dst.extend_from_slice(&name.to_le_bytes());
            dst.extend_from_slice(&ty.to_le_bytes());
            dst.extend_from_slice(&flg.to_le_bytes());
            dst.extend_from_slice(&0u32.to_le_bytes());
            dst.extend_from_slice(&off.to_le_bytes());
            dst.extend_from_slice(&sz.to_le_bytes());
            dst.extend_from_slice(&lnk.to_le_bytes());
            dst.extend_from_slice(&0u32.to_le_bytes());
            dst.extend_from_slice(&4u32.to_le_bytes());
            dst.extend_from_slice(&esz.to_le_bytes());
        };
        push_sh(&mut obj, 0, 0, 0, 0, 0, 0, 0);
        push_sh(&mut obj, 1, 1, 6, text_off, 1, 0, 0); // .text (SHT_PROGBITS, ALLOC|EXEC)
        push_sh(&mut obj, 7, SHT_SYMTAB, 0, sym_off, sym_sz, 3, 16); // .symtab
        push_sh(&mut obj, 15, SHT_STRTAB, 0, str_off, 4, 0, 0); // .strtab
        push_sh(&mut obj, 23, SHT_STRTAB, 0, shstr_off, shstr.len() as u32, 0, 0); // .shstrtab

        let mut amp_ar = Vec::new();
        amp_ar.extend_from_slice(AR_MAGIC);
        let mut long_4000 = vec![b'x'; 4000];
        long_4000.extend_from_slice(b"/\n");
        push_ar_header(&mut amp_ar, b"//", 0, 0, 0, 0, long_4000.len());
        amp_ar.extend_from_slice(&long_4000);
        push_ar_header(&mut amp_ar, b"/0", 0, 0, 0, 0o100644, obj.len());
        amp_ar.extend_from_slice(&obj);
        if amp_ar.len() % 2 == 1 {
            amp_ar.push(b'\n');
        }
        assert!(parse_ar_archive(&amp_ar).is_ok(), "single 4000-byte member archive is valid");

        sys.mock.files.insert(b"amp.a".to_vec(), amp_ar);
        sys.mock.stdout.clear();
        sys.mock.stderr.clear();
        assert_eq!(run_nm(b"nm", &[b"-A", b"amp.a"], &mut sys), 1);
        assert!(sys.mock.stdout.is_empty(), "amplification bomb must not emit partial stdout");
        assert!(
            sys.mock.stderr.windows(b"exceeds maximum output budget".len()).any(|w| w == b"exceeds maximum output budget"),
            "expected output budget diagnostic, got: {:?}",
            alloc::string::String::from_utf8_lossy(&sys.mock.stderr)
        );
    }

    #[test]
    fn redteam_elf_aliased_strtab_and_overlapping_section_amplification_rejected() {
        // 1. ELF32 with a 4096-byte symbol name in .strtab and 200 symbols all referencing st_name = 1
        //    (200 * 4096 = 800 KiB > max(256 KiB, 8 * ~8 KiB) = 256 KiB) -> rejected by nm and ar -s!
        let push_sh = |dst: &mut Vec<u8>, name: u32, ty: u32, flg: u32, off: u32, sz: u32, lnk: u32, esz: u32| {
            dst.extend_from_slice(&name.to_le_bytes());
            dst.extend_from_slice(&ty.to_le_bytes());
            dst.extend_from_slice(&flg.to_le_bytes());
            dst.extend_from_slice(&0u32.to_le_bytes());
            dst.extend_from_slice(&off.to_le_bytes());
            dst.extend_from_slice(&sz.to_le_bytes());
            dst.extend_from_slice(&lnk.to_le_bytes());
            dst.extend_from_slice(&0u32.to_le_bytes());
            dst.extend_from_slice(&4u32.to_le_bytes());
            dst.extend_from_slice(&esz.to_le_bytes());
        };
        let mut sym_bomb = vec![0u8; 52];
        sym_bomb[0..4].copy_from_slice(ELF_MAGIC);
        sym_bomb[4] = ELFCLASS32;
        sym_bomb[5] = 1;
        sym_bomb[6] = 1;
        sym_bomb[16..18].copy_from_slice(&1u16.to_le_bytes());
        sym_bomb[18..20].copy_from_slice(&3u16.to_le_bytes());
        sym_bomb[20..24].copy_from_slice(&1u32.to_le_bytes());
        sym_bomb[40..42].copy_from_slice(&52u16.to_le_bytes());
        sym_bomb[46..48].copy_from_slice(&40u16.to_le_bytes());
        sym_bomb[48..50].copy_from_slice(&5u16.to_le_bytes());
        sym_bomb[50..52].copy_from_slice(&4u16.to_le_bytes());
        let text_off = sym_bomb.len() as u32;
        sym_bomb.extend_from_slice(b"\xc3\x00\x00\x00");
        let str_off = sym_bomb.len() as u32;
        sym_bomb.push(0);
        sym_bomb.extend(core::iter::repeat_n(b'Z', 4096));
        sym_bomb.push(0);
        let str_sz = (sym_bomb.len() as u32) - str_off;
        while sym_bomb.len() % 4 != 0 {
            sym_bomb.push(0);
        }
        let sym_off = sym_bomb.len() as u32;
        sym_bomb.extend_from_slice(&[0u8; 16]);
        for k in 0..200u32 {
            sym_bomb.extend_from_slice(&1u32.to_le_bytes());
            sym_bomb.extend_from_slice(&k.to_le_bytes());
            sym_bomb.extend_from_slice(&1u32.to_le_bytes());
            sym_bomb.push((STB_GLOBAL << 4) | 2);
            sym_bomb.push(0);
            sym_bomb.extend_from_slice(&1u16.to_le_bytes());
        }
        let sym_sz = (201 * 16) as u32;
        let shstr = b"\0.text\0.symtab\0.strtab\0.shstrtab\0";
        let shstr_off = sym_bomb.len() as u32;
        sym_bomb.extend_from_slice(shstr);
        while sym_bomb.len() % 4 != 0 {
            sym_bomb.push(0);
        }
        let shoff = sym_bomb.len() as u32;
        sym_bomb[32..36].copy_from_slice(&shoff.to_le_bytes());
        push_sh(&mut sym_bomb, 0, 0, 0, 0, 0, 0, 0);
        push_sh(&mut sym_bomb, 1, 1, 6, text_off, 1, 0, 0);
        push_sh(&mut sym_bomb, 7, SHT_SYMTAB, 0, sym_off, sym_sz, 3, 16);
        push_sh(&mut sym_bomb, 15, SHT_STRTAB, 0, str_off, str_sz, 0, 0);
        push_sh(&mut sym_bomb, 23, SHT_STRTAB, 0, shstr_off, shstr.len() as u32, 0, 0);

        let mut sys = BintoolsTestSys::default();
        sys.mock.files.insert(b"symbomb.o".to_vec(), sym_bomb);
        assert_eq!(run_nm(b"nm", &[b"symbomb.o"], &mut sys), 1);
        assert!(sys.mock.stdout.is_empty());
        assert_eq!(run_ar(b"ar", &[b"rcS", b"raw.a", b"symbomb.o"], &mut sys), 0);
        let unindexed = sys.mock.files[b"raw.a".as_slice()].clone();
        assert_eq!(run_ranlib(b"ranlib", &[b"raw.a"], &mut sys), 1);
        assert_eq!(sys.mock.files[b"raw.a".as_slice()], unindexed);

        // 2. ELF32 with 100 overlapping 8 KiB sections pointing at the same payload
        //    (800 KiB > max(256 KiB, 4 * ~12 KiB) = 256 KiB):
        //    - non-SHF_ALLOC `.comment` sections rejected by `strip_elf_bytes(..., StripMode::Debug)`
        //    - SHF_ALLOC `.data` sections bounded in `scan_strings_data`!
        let build_overlapping_elf = |sec_flags: u32| -> Vec<u8> {
            let n_ov: u16 = 100;
            let mut ov_elf = vec![0u8; 52];
            ov_elf[0..4].copy_from_slice(ELF_MAGIC);
            ov_elf[4] = ELFCLASS32;
            ov_elf[5] = 1;
            ov_elf[6] = 1;
            ov_elf[16..18].copy_from_slice(&1u16.to_le_bytes());
            ov_elf[18..20].copy_from_slice(&3u16.to_le_bytes());
            ov_elf[20..24].copy_from_slice(&1u32.to_le_bytes());
            ov_elf[40..42].copy_from_slice(&52u16.to_le_bytes());
            ov_elf[46..48].copy_from_slice(&40u16.to_le_bytes());
            ov_elf[48..50].copy_from_slice(&(n_ov + 2).to_le_bytes());
            ov_elf[50..52].copy_from_slice(&1u16.to_le_bytes());
            let ov_shstr = b"\0.shstrtab\0.comment\0";
            let ov_shstr_off = ov_elf.len() as u32;
            ov_elf.extend_from_slice(ov_shstr);
            while ov_elf.len() % 4 != 0 {
                ov_elf.push(0);
            }
            let payload_off = ov_elf.len() as u32;
            for _ in 0..512 {
                ov_elf.extend_from_slice(b"ABCDEFGHIJKLMNO\n");
            }
            let payload_sz = 512 * 16u32; // 8 KiB
            let ov_shoff = ov_elf.len() as u32;
            ov_elf[32..36].copy_from_slice(&ov_shoff.to_le_bytes());
            push_sh(&mut ov_elf, 0, 0, 0, 0, 0, 0, 0);
            push_sh(&mut ov_elf, 1, SHT_STRTAB, 0, ov_shstr_off, ov_shstr.len() as u32, 0, 0);
            for _ in 0..n_ov {
                push_sh(&mut ov_elf, 11, 1, sec_flags, payload_off, payload_sz, 0, 0);
            }
            ov_elf
        };

        assert!(strip_elf_bytes(&build_overlapping_elf(0), StripMode::Debug).is_err());
        let mut s_out = Vec::new();
        scan_strings_data(&build_overlapping_elf(2), false, 4, None, &mut s_out);
        assert!(s_out.len() <= 300 * 1024, "strings scan must stay bounded: got {}", s_out.len());
    }

    #[test]
    fn ranlib_rebuilds_symbol_index_and_supports_deterministic_flag() {
        let mut obj = vec![0u8; 52];
        obj[0..4].copy_from_slice(ELF_MAGIC);
        obj[4] = ELFCLASS32;
        obj[5] = ELFDATA2LSB;
        obj[6] = 1;
        obj[16..18].copy_from_slice(&1u16.to_le_bytes());
        obj[18..20].copy_from_slice(&3u16.to_le_bytes());
        obj[20..24].copy_from_slice(&1u32.to_le_bytes());
        obj[40..42].copy_from_slice(&52u16.to_le_bytes());
        obj[46..48].copy_from_slice(&40u16.to_le_bytes());
        obj[48..50].copy_from_slice(&5u16.to_le_bytes());
        obj[50..52].copy_from_slice(&4u16.to_le_bytes());
        let text_off = obj.len() as u32;
        obj.extend_from_slice(b"\xc3\x00\x00\x00");
        let str_off = obj.len() as u32;
        obj.extend_from_slice(b"\0exported_fn\0");
        while obj.len() % 4 != 0 {
            obj.push(0);
        }
        let sym_off = obj.len() as u32;
        obj.extend_from_slice(&[0u8; 16]);
        obj.extend_from_slice(&1u32.to_le_bytes());
        obj.extend_from_slice(&0u32.to_le_bytes());
        obj.extend_from_slice(&1u32.to_le_bytes());
        obj.push((STB_GLOBAL << 4) | 2);
        obj.push(0);
        obj.extend_from_slice(&1u16.to_le_bytes());
        let shstr = b"\0.text\0.symtab\0.strtab\0.shstrtab\0";
        let shstr_off = obj.len() as u32;
        obj.extend_from_slice(shstr);
        while obj.len() % 4 != 0 {
            obj.push(0);
        }
        let shoff = obj.len() as u32;
        obj[32..36].copy_from_slice(&shoff.to_le_bytes());
        let push_sh = |dst: &mut Vec<u8>, name: u32, ty: u32, flg: u32, off: u32, sz: u32, lnk: u32, esz: u32| {
            dst.extend_from_slice(&name.to_le_bytes());
            dst.extend_from_slice(&ty.to_le_bytes());
            dst.extend_from_slice(&flg.to_le_bytes());
            dst.extend_from_slice(&0u32.to_le_bytes());
            dst.extend_from_slice(&off.to_le_bytes());
            dst.extend_from_slice(&sz.to_le_bytes());
            dst.extend_from_slice(&lnk.to_le_bytes());
            dst.extend_from_slice(&0u32.to_le_bytes());
            dst.extend_from_slice(&4u32.to_le_bytes());
            dst.extend_from_slice(&esz.to_le_bytes());
        };
        push_sh(&mut obj, 0, 0, 0, 0, 0, 0, 0);
        push_sh(&mut obj, 1, 1, 6, text_off, 1, 0, 0);
        push_sh(&mut obj, 7, SHT_SYMTAB, 0, sym_off, 32, 3, 16);
        push_sh(&mut obj, 15, SHT_STRTAB, 0, str_off, 13, 0, 0);
        push_sh(&mut obj, 23, SHT_STRTAB, 0, shstr_off, shstr.len() as u32, 0, 0);

        let mut sys = BintoolsTestSys::default();
        sys.mock.files.insert(b"fn.o".to_vec(), obj);
        sys.mock.stats.insert(b"fn.o".to_vec(), FileStat {
            mtime_sec: 123456789, uid: 42, gid: 43, ..Default::default()
        });
        // Create archive WITHOUT symbol table (`ar -rcS`)
        assert_eq!(run_ar(b"ar", &[b"-rcS", b"libfn.a", b"fn.o"], &mut sys), 0);
        let before = parse_ar_archive(sys.mock.files.get(b"libfn.a".as_slice()).unwrap()).unwrap();
        assert!(before.symtab.is_empty());
        let original_mtime = before.members[0].mtime;

        // Rebuild symbol table via `ranlib -D`
        assert_eq!(
            run_ranlib(b"ranlib", &[b"-D", b"--plugin", b"lto.so", b"libfn.a"], &mut sys),
            0
        );
        let after = parse_ar_archive(sys.mock.files.get(b"libfn.a".as_slice()).unwrap()).unwrap();
        assert!(after.symtab.iter().any(|e| e.name == b"exported_fn"));
        assert_eq!(after.members[0].mtime, original_mtime);
        assert_eq!(after.members[0].uid, 42);
        assert_eq!(after.members[0].gid, 43);
    }
}
