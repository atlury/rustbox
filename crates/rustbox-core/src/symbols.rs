//! ELF symbol tables used by the kernel build tools.
use alloc::{
    string::{String, ToString},
    vec::Vec,
};
use elf::{
    ElfBytes,
    abi::*,
    endian::{AnyEndian, EndianParse},
    file::Class,
    section::{SectionHeader, SectionHeaderTable},
    symbol::SymbolTable,
};

fn extended_indices<'a>(
    file: &ElfBytes<'a, AnyEndian>,
    headers: &SectionHeaderTable<'a, AnyEndian>,
    table_kind: u32,
    symbols: usize,
) -> Result<Option<&'a [u8]>, String> {
    let Some((table_index, _)) = headers
        .iter()
        .enumerate()
        .find(|(_, section)| section.sh_type == table_kind)
    else {
        return Ok(None);
    };
    table_indices(file, headers, table_index, symbols)
}

pub fn table_indices<'a>(
    file: &ElfBytes<'a, AnyEndian>,
    headers: &SectionHeaderTable<'a, AnyEndian>,
    table_index: usize,
    symbols: usize,
) -> Result<Option<&'a [u8]>, String> {
    let parse = |error: elf::ParseError| error.to_string();
    let Some(section) = headers.iter().find(|section| {
        section.sh_type == SHT_SYMTAB_SHNDX && section.sh_link as usize == table_index
    }) else {
        return Ok(None);
    };
    if section.sh_entsize != 4
        || section.sh_size
            != u64::try_from(symbols)
                .ok()
                .and_then(|count| count.checked_mul(4))
                .ok_or("extended symbol index table is too large")?
    {
        return Err("invalid extended symbol index table".into());
    }
    let (bytes, compression) = file.section_data(&section).map_err(parse)?;
    if compression.is_some() {
        return Err("compressed extended symbol indices are unsupported".into());
    }
    Ok(Some(bytes))
}

pub fn section_index(
    file: &ElfBytes<'_, AnyEndian>,
    ordinal: usize,
    stored: u16,
    extended: Option<&[u8]>,
) -> Result<u32, String> {
    if stored != SHN_XINDEX {
        return Ok(u32::from(stored));
    }
    let bytes = extended.ok_or("missing extended symbol index table")?;
    let mut offset = ordinal
        .checked_mul(4)
        .ok_or("extended symbol index offset overflow")?;
    file.ehdr
        .endianness
        .parse_u32_at(&mut offset, bytes)
        .map_err(|error| error.to_string())
}

pub fn archive_index_symbols(
    data: &[u8],
    member: u32,
    out: &mut crate::archive::SymbolIndex,
) -> Result<bool, String> {
    if !data.starts_with(b"\x7fELF") {
        return Ok(false);
    }
    let parse = |error: elf::ParseError| error.to_string();
    let file = crate::read_elf(data)?;
    let Some((table, names)) = file.symbol_table().map_err(parse)? else {
        return Ok(true);
    };
    let headers = file
        .section_headers()
        .ok_or("symbol table without section headers")?;
    let extended = extended_indices(&file, &headers, SHT_SYMTAB, table.len())?;
    let mut scan_budget = 256 * 1024 * 1024usize;
    for (ordinal, symbol) in table.into_iter().enumerate() {
        let index = section_index(&file, ordinal, symbol.st_shndx, extended)?;
        if symbol.st_name == 0
            || index == u32::from(SHN_UNDEF)
            || matches!(symbol.st_symtype(), STT_SECTION | STT_FILE)
            || !matches!(symbol.st_bind(), STB_GLOBAL | STB_WEAK | STB_GNU_UNIQUE)
        {
            continue;
        }
        if symbol.st_shndx == SHN_XINDEX
            && usize::try_from(index).map_or(true, |i| i >= headers.len())
        {
            return Err("invalid extended symbol section index".into());
        }
        let name = names.get_raw(symbol.st_name as usize).map_err(parse)?;
        scan_budget = scan_budget
            .checked_sub(name.len() + 1)
            .ok_or("ELF name scan exceeds 256 MiB")?;
        if !name.is_empty() {
            out.names
                .try_reserve(name.len() + 1)
                .and_then(|_| out.members.try_reserve(1))
                .map_err(|_| "archive index exceeds memory budget")?;
            out.names.extend_from_slice(name);
            out.names.push(0);
            out.members.push(member);
        }
    }
    Ok(true)
}

// Build the index once. A linear scan of VERNEED for each dynamic symbol
// makes large shared libraries unnecessarily expensive to list.
#[derive(Default)]
struct Versions<'a> {
    ids: &'a [u8],
    names: alloc::vec::Vec<Option<(&'a [u8], bool)>>,
}

impl<'a> Versions<'a> {
    fn insert(&mut self, raw_id: u16, entry: (&'a [u8], bool)) -> Result<(), String> {
        let idx = usize::from(raw_id & VER_NDX_VERSION);
        if self.names.len() <= idx {
            self.names
                .try_reserve(idx + 1 - self.names.len())
                .map_err(|_| "version table exceeds memory budget")?;
            self.names.resize(idx + 1, None);
        }
        self.names[idx] = Some(entry);
        Ok(())
    }
}

fn versions<'a>(
    file: &ElfBytes<'a, AnyEndian>,
    headers: &SectionHeaderTable<'a, AnyEndian>,
    count: usize,
) -> Result<Versions<'a>, String> {
    use elf::{gnu_symver::*, parse::ParseAt};
    let mut result = Versions::default();
    let Some(v) = headers.iter().find(|s| s.sh_type == SHT_GNU_VERSYM) else {
        return Ok(result);
    };
    let parse = |e: elf::ParseError| e.to_string();
    let (ids, compression) = file.section_data(&v).map_err(parse)?;
    if compression.is_some()
        || v.sh_entsize != 2
        || ids.len() != count * 2
        || headers.get(v.sh_link as usize).map_err(parse)?.sh_type != SHT_DYNSYM
    {
        return Err("invalid symbol version table".into());
    }
    result.ids = ids;
    let (endian, class) = (file.ehdr.endianness, file.ehdr.class);
    for s in headers
        .iter()
        .filter(|s| matches!(s.sh_type, SHT_GNU_VERDEF | SHT_GNU_VERNEED))
    {
        let strings = file
            .section_data_as_strtab(&headers.get(s.sh_link as usize).map_err(parse)?)
            .map_err(parse)?;
        let (data, compressed) = file.section_data(&s).map_err(parse)?;
        if compressed.is_some() {
            return Err("compressed symbol versions".into());
        }
        let mut offset = 0usize;
        for n in 0..s.sh_info {
            let start = offset;
            let next = if s.sh_type == SHT_GNU_VERDEF {
                let v = VerDef::parse_at(endian, class, &mut offset, data).map_err(parse)?;
                if v.vd_cnt == 0 || v.vd_aux < 20 {
                    return Err("invalid version definition".into());
                }
                let mut pos = start
                    .checked_add(v.vd_aux as usize)
                    .ok_or("invalid version definition")?;
                let a = VerDefAux::parse_at(endian, class, &mut pos, data).map_err(parse)?;
                result.insert(
                    v.vd_ndx,
                    (strings.get_raw(a.vda_name as usize).map_err(parse)?, true),
                )?;
                v.vd_next
            } else {
                let v = VerNeed::parse_at(endian, class, &mut offset, data).map_err(parse)?;
                let mut pos = start
                    .checked_add(v.vn_aux as usize)
                    .ok_or("invalid version link")?;
                for i in 0..v.vn_cnt {
                    let base = pos;
                    let a = VerNeedAux::parse_at(endian, class, &mut pos, data).map_err(parse)?;
                    let name = strings.get_raw(a.vna_name as usize).map_err(parse)?;
                    result.insert(a.vna_other, (name, false))?;
                    if i + 1 < v.vn_cnt && a.vna_next < 16 {
                        return Err("invalid auxiliary version link".into());
                    }
                    pos = base
                        .checked_add(a.vna_next as usize)
                        .ok_or("invalid auxiliary version link")?;
                }
                v.vn_next
            };
            if n + 1 < s.sh_info && (next as usize) < offset - start {
                return Err("invalid version link".into());
            }
            offset = start
                .checked_add(next as usize)
                .ok_or("invalid version link")?;
        }
    }
    Ok(result)
}

pub struct Symbol<'a> {
    pub name: &'a [u8],
    pub version: &'a [u8],
    pub default_version: bool,
    pub address: u64,
    pub kind: u8,
    defined: bool,
    ordinal: u32,
    elf32: bool,
}

impl Symbol<'_> {
    pub fn prefix<'a>(&self, bytes: &'a mut [u8; 19]) -> &'a [u8] {
        bytes.fill(b' ');
        if self.defined {
            let mut value = self.address;
            for byte in bytes[..16].iter_mut().rev() {
                *byte = b"0123456789abcdef"[(value & 15) as usize];
                value >>= 4;
            }
        }
        bytes[17] = self.kind;
        if self.elf32 { &bytes[8..] } else { bytes }
    }
}

#[derive(Clone, Copy)]
struct Kind {
    code: u8,
    lower_local: bool,
}

fn section_kind(section: SectionHeader, name: &[u8]) -> Kind {
    let flags = section.sh_flags;
    let (code, lower_local) = if flags & u64::from(SHF_EXECINSTR) != 0 {
        (b'T', true)
    } else if flags & u64::from(SHF_ALLOC) != 0 {
        if section.sh_type == SHT_NOBITS {
            (b'B', true)
        } else if flags & u64::from(SHF_WRITE) != 0 {
            (b'D', true)
        } else {
            (b'R', true)
        }
    } else if name.starts_with(b".debug")
        || name.starts_with(b".zdebug")
        || name.starts_with(b".stab")
    {
        (b'N', false)
    } else if flags & u64::from(SHF_WRITE) != 0 {
        (b'?', false)
    } else {
        (b'N', true)
    };
    Kind { code, lower_local }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Sort {
    Name,
    Numeric,
    None,
}

#[derive(Clone, Copy)]
pub struct Options {
    pub sort: Sort,
    pub dynamic: bool,
    pub defined_only: bool,
    pub undefined_only: bool,
    pub external_only: bool,
}

pub fn read(data: &[u8], options: Options) -> Result<Option<Vec<Symbol<'_>>>, String> {
    let parse = |e: elf::ParseError| e.to_string();
    let file = crate::read_elf(data)?;
    let arm = file.ehdr.e_machine == EM_AARCH64;
    let elf32 = file.ehdr.class == Class::ELF32;
    let (headers, section_names) = file.section_headers_with_strtab().map_err(parse)?;
    let Some(headers) = headers else {
        return Ok(None);
    };
    if section_names.is_some() {
        let idx = if file.ehdr.e_shstrndx == SHN_XINDEX {
            headers.get(0).map_err(parse)?.sh_link as usize
        } else {
            usize::from(file.ehdr.e_shstrndx)
        };
        if headers.get(idx).map_err(parse)?.sh_type != SHT_STRTAB {
            return Err("invalid section name table".into());
        }
    }
    // Charge every lookup, including repeated names and omitted mapping symbols.
    let mut scan_budget = 256 * 1024 * 1024usize;
    let mut charge = |name: &[u8]| -> Result<(), String> {
        scan_budget = scan_budget
            .checked_sub(name.len() + 1)
            .ok_or("ELF name scan exceeds 256 MiB")?;
        Ok(())
    };
    let mut kinds = Vec::new();
    kinds
        .try_reserve_exact(headers.len())
        .map_err(|_| "too many sections")?;
    for section in headers {
        let entsize = if elf32 { 16 } else { 24 };
        if matches!(section.sh_type, SHT_SYMTAB | SHT_DYNSYM)
            && (section.sh_entsize != entsize
                || section.sh_size % entsize != 0
                || headers
                    .get(section.sh_link as usize)
                    .map_err(parse)?
                    .sh_type
                    != SHT_STRTAB)
        {
            return Err("invalid symbol table".into());
        }
        let name = match section_names {
            Some(names) => names.get_raw(section.sh_name as usize).map_err(parse)?,
            None => &[][..],
        };
        charge(name)?;
        kinds.push(section_kind(section, name));
    }
    let table_kind = if options.dynamic {
        SHT_DYNSYM
    } else {
        SHT_SYMTAB
    };
    let selected = if options.dynamic {
        file.dynamic_symbol_table().map_err(parse)?
    } else {
        file.symbol_table().map_err(parse)?
    };
    let Some((table, names)) = selected else {
        return Ok(None);
    };
    let extended = extended_indices(&file, &headers, table_kind, table.len())?;
    let versions = if options.dynamic {
        versions(&file, &headers, table.len())?
    } else {
        Versions::default()
    };
    let mut rows = Vec::new();
    rows.try_reserve_exact(table.len())
        .map_err(|_| "symbol table exceeds memory budget")?;
    let mut remaining = 128 * 1024 * 1024usize;
    for (ordinal, sym) in table.into_iter().enumerate() {
        let typ = sym.st_symtype();
        if sym.st_name == 0 || matches!(typ, STT_SECTION | STT_FILE) {
            continue;
        }
        let name = names.get_raw(sym.st_name as usize).map_err(parse)?;
        charge(name)?;
        if arm && matches!(name, [b'$', b'x' | b'd'] | [b'$', b'x' | b'd', b'.', ..]) {
            continue;
        }
        let index = section_index(&file, ordinal, sym.st_shndx, extended)?;
        let defined = index != u32::from(SHN_UNDEF);
        if (options.defined_only && !defined)
            || (options.undefined_only && defined)
            || (options.external_only && sym.st_bind() == STB_LOCAL)
        {
            continue;
        }
        let base = match (sym.st_shndx, index) {
            (SHN_XINDEX, index) => *kinds
                .get(usize::try_from(index).map_err(|_| "invalid extended symbol section")?)
                .ok_or("invalid extended symbol section")?,
            (_, index) if index == u32::from(SHN_COMMON) => Kind {
                code: b'C',
                lower_local: true,
            },
            (_, index) if index == u32::from(SHN_ABS) => Kind {
                code: b'A',
                lower_local: true,
            },
            (_, index) if index == u32::from(SHN_UNDEF) => Kind {
                code: b'U',
                lower_local: false,
            },
            (SHN_LORESERVE.., _) => {
                return Err("unsupported reserved symbol section index".into());
            }
            (_, index) => *kinds
                .get(usize::try_from(index).map_err(|_| "invalid symbol section")?)
                .ok_or("unsupported or invalid symbol section")?,
        };
        let kind = match sym.st_bind() {
            STB_GNU_UNIQUE if defined => b'u',
            _ if typ == STT_GNU_IFUNC && defined => b'i',
            STB_WEAK => match (typ == STT_OBJECT, defined) {
                (true, true) => b'V',
                (true, false) => b'v',
                (false, true) => b'W',
                (false, false) => b'w',
            },
            STB_LOCAL if base.lower_local => base.code.to_ascii_lowercase(),
            _ => base.code,
        };
        let mut version: &[u8] = &[];
        let mut default_version = false;
        if !versions.ids.is_empty() {
            let raw = file
                .ehdr
                .endianness
                .parse_u16_at(&mut (ordinal * 2), versions.ids)
                .map_err(parse)?;
            let id = raw & VER_NDX_VERSION;
            if id > VER_NDX_GLOBAL {
                let &(suffix, export) = versions
                    .names
                    .get(usize::from(id))
                    .and_then(Option::as_ref)
                    .ok_or("missing symbol version")?;
                if sym.st_shndx != SHN_ABS || name != suffix {
                    charge(suffix)?;
                    version = suffix;
                    default_version = export && defined && raw & VER_NDX_HIDDEN == 0;
                }
            }
        }
        remaining = remaining
            .checked_sub(name.len() + version.len() + 22)
            .ok_or("symbol listing exceeds 128 MiB")?;
        rows.push(Symbol {
            name,
            version,
            default_version,
            address: if sym.st_shndx == SHN_COMMON {
                sym.st_size
            } else {
                sym.st_value
            },
            kind,
            defined,
            elf32,
            ordinal: u32::try_from(ordinal).map_err(|_| "too many symbols")?,
        });
    }
    if options.sort != Sort::None {
        rows.sort_unstable_by(|a, b| {
            if options.sort == Sort::Numeric {
                (a.defined, a.address, a.name).cmp(&(b.defined, b.address, b.name))
            } else {
                a.name.cmp(b.name)
            }
            .then_with(|| a.ordinal.cmp(&b.ordinal))
        });
    }
    Ok(Some(rows))
}

pub fn table<'a>(
    file: &ElfBytes<'a, AnyEndian>,
    s: &SectionHeader,
) -> Result<
    (
        SymbolTable<'a, AnyEndian>,
        elf::string_table::StringTable<'a>,
    ),
    String,
> {
    if !matches!(s.sh_type, SHT_SYMTAB | SHT_DYNSYM) {
        return Err("invalid symbol table link".into());
    }
    let width = if file.ehdr.class == Class::ELF64 {
        24
    } else {
        16
    };
    if s.sh_entsize != width || s.sh_size % width != 0 {
        return Err("invalid symbol entry size".into());
    }
    let linked = file
        .section_headers()
        .ok_or("missing sections")?
        .get(s.sh_link as usize)
        .map_err(|e| e.to_string())?;
    let (bytes, comp) = file.section_data(s).map_err(|e| e.to_string())?;
    if comp.is_some() {
        return Err("compressed symbol table".into());
    }
    Ok((
        SymbolTable::new(file.ehdr.endianness, file.ehdr.class, bytes),
        file.section_data_as_strtab(&linked)
            .map_err(|e| e.to_string())?,
    ))
}
