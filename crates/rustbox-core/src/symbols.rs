//! Regular ELF64 symbol tables for the kernel build hosts.
use alloc::{
    string::{String, ToString},
    vec::Vec,
};
use elf::{ElfBytes, abi::*, endian::AnyEndian, file::Class, section::SectionHeader};

pub struct Symbol<'a> {
    pub name: &'a [u8],
    pub address: u64,
    pub kind: u8,
    defined: bool,
    ordinal: u32,
}

impl Symbol<'_> {
    pub fn prefix(&self) -> [u8; 19] {
        let mut bytes = [b' '; 19];
        if self.defined {
            let mut value = self.address;
            for byte in bytes[..16].iter_mut().rev() {
                *byte = b"0123456789abcdef"[(value & 15) as usize];
                value >>= 4;
            }
        }
        bytes[17] = self.kind;
        bytes
    }
}

fn section_kind(section: SectionHeader, name: &[u8]) -> u8 {
    let flags = section.sh_flags;
    if flags & u64::from(SHF_EXECINSTR) != 0 {
        b'T'
    } else if flags & u64::from(SHF_ALLOC) != 0 {
        if section.sh_type == SHT_NOBITS {
            b'B'
        } else if flags & u64::from(SHF_WRITE) != 0 {
            b'D'
        } else {
            b'R'
        }
    } else if name.starts_with(b".debug")
        || name.starts_with(b".zdebug")
        || name.starts_with(b".stab")
    {
        b'N'
    } else {
        b'n'
    }
}

pub fn read(data: &[u8], numeric: bool) -> Result<Option<Vec<Symbol<'_>>>, String> {
    let parse = |e: elf::ParseError| e.to_string();
    let file = ElfBytes::<AnyEndian>::minimal_parse(data).map_err(parse)?;
    let arm = file.ehdr.e_machine == EM_AARCH64;
    if file.ehdr.class != Class::ELF64 || !(arm || file.ehdr.e_machine == EM_X86_64) {
        return Err("expected x86_64 or AArch64 ELF64".into());
    }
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
        if section.sh_type == SHT_SYMTAB
            && (section.sh_entsize != 24
                || section.sh_size % 24 != 0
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
    let Some((table, names)) = file.symbol_table().map_err(parse)? else {
        return Ok(None);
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
        let defined = sym.st_shndx != SHN_UNDEF;
        let base = match sym.st_shndx {
            SHN_COMMON => b'C',
            SHN_ABS => b'A',
            SHN_UNDEF => b'U',
            SHN_LORESERVE.. => return Err("unsupported reserved symbol section index".into()),
            i => *kinds
                .get(usize::from(i))
                .ok_or("unsupported or invalid symbol section")?,
        };
        let kind = match sym.st_bind() {
            STB_GNU_UNIQUE => b'u',
            _ if typ == STT_GNU_IFUNC => b'i',
            STB_WEAK => match (typ == STT_OBJECT, defined) {
                (true, true) => b'V',
                (true, false) => b'v',
                (false, true) => b'W',
                (false, false) => b'w',
            },
            STB_LOCAL if base != b'N' => base.to_ascii_lowercase(),
            _ => base,
        };
        remaining = remaining
            .checked_sub(name.len() + 20)
            .ok_or("symbol listing exceeds 128 MiB")?;
        rows.push(Symbol {
            name,
            address: if sym.st_shndx == SHN_COMMON {
                sym.st_size
            } else {
                sym.st_value
            },
            kind,
            defined,
            ordinal: u32::try_from(ordinal).map_err(|_| "too many symbols")?,
        });
    }
    rows.sort_unstable_by(|a, b| {
        if numeric {
            (a.defined, a.address, a.name).cmp(&(b.defined, b.address, b.name))
        } else {
            a.name.cmp(b.name)
        }
        .then_with(|| a.ordinal.cmp(&b.ordinal))
    });
    Ok(Some(rows))
}
