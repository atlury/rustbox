use alloc::{
    borrow::Cow,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use elf::{
    ElfBytes,
    abi::*,
    endian::{AnyEndian, EndianParse},
    file::Class,
    section::SectionHeader,
};

#[derive(Default)]
pub struct Options<'a> {
    pub remove: Vec<&'a [u8]>,
    pub only: Vec<&'a [u8]>,
    pub prefix: &'a [u8],
    pub alloc_prefix: &'a [u8],
    pub all: bool,
    pub debug: bool,
    pub binary: bool,
}

type Result<T> = core::result::Result<T, String>;
fn parse(e: elf::ParseError) -> String {
    e.to_string()
}

struct Section<'a> {
    h: SectionHeader,
    name: &'a [u8],
    bytes: Cow<'a, [u8]>,
}

fn range(offset: u64, size: u64, limit: usize) -> Result<core::ops::Range<usize>> {
    let end = offset
        .checked_add(size)
        .filter(|&n| n <= limit as u64)
        .ok_or("invalid ELF range")?;
    Ok(offset as usize..end as usize)
}

fn grow(out: &mut Vec<u8>, len: usize) -> Result<()> {
    if len > 1 << 30 {
        return Err("ELF output exceeds 1 GiB".into());
    }
    if len > out.len() {
        out.try_reserve(len - out.len())
            .map_err(|_| "ELF output allocation failed")?;
        out.resize(len, 0);
    }
    Ok(())
}

fn aligned(n: usize, a: u64) -> Result<usize> {
    let a = usize::try_from(a.max(1)).map_err(|_| "invalid ELF alignment")?;
    if !a.is_power_of_two() {
        return Err("invalid ELF alignment".into());
    }
    n.checked_add(a - 1)
        .map(|v| v & !(a - 1))
        .ok_or_else(|| "ELF alignment overflow".into())
}

struct NameFilter<'a> {
    exact: alloc::collections::BTreeSet<&'a [u8]>,
    prefixes: Vec<&'a [u8]>,
}

impl<'a> NameFilter<'a> {
    fn new(list: &[&'a [u8]]) -> Self {
        let mut exact = alloc::collections::BTreeSet::new();
        let mut prefixes = Vec::new();
        for &pattern in list {
            match pattern.strip_suffix(b"*") {
                Some(prefix) => prefixes.push(prefix),
                None => {
                    exact.insert(pattern);
                }
            }
        }
        Self { exact, prefixes }
    }

    #[inline]
    fn matches(&self, name: &[u8]) -> bool {
        self.exact.contains(name) || self.prefixes.iter().any(|p| name.starts_with(p))
    }
}

fn binary(
    file: &ElfBytes<'_, AnyEndian>,
    sections: &[Section<'_>],
    opt: &Options,
) -> Result<Vec<u8>> {
    let remove_filter = NameFilter::new(&opt.remove);
    let only_filter = NameFilter::new(&opt.only);
    let mut regions = Vec::new();
    let mut first = u64::MAX;
    let mut last = 0;
    for s in sections {
        let h = &s.h;
        if h.sh_flags & SHF_ALLOC as u64 == 0
            || s.bytes.is_empty()
            || remove_filter.matches(s.name)
            || !opt.only.is_empty() && !only_filter.matches(s.name)
        {
            continue;
        }
        let mut addr = h.sh_addr;
        if let Some(ph) = file.segments() {
            for p in ph {
                if p.p_type == PT_LOAD
                    && h.sh_offset
                        .checked_sub(p.p_offset)
                        .and_then(|d| d.checked_add(h.sh_size))
                        .is_some_and(|n| n <= p.p_filesz)
                    && let Some(delta) = addr.checked_sub(p.p_vaddr)
                    && delta.checked_add(h.sh_size).is_some_and(|n| n <= p.p_memsz)
                {
                    addr = p
                        .p_paddr
                        .checked_add(delta)
                        .ok_or("ELF load address overflow")?;
                    break;
                }
            }
        }
        first = first.min(addr);
        last = last.max(
            addr.checked_add(h.sh_size)
                .ok_or("ELF image range overflow")?,
        );
        regions.push((addr, &*s.bytes));
    }
    let mut out = Vec::new();
    if !regions.is_empty() {
        grow(
            &mut out,
            (last - first)
                .try_into()
                .map_err(|_| "ELF image too large")?,
        )?;
    }
    for (addr, bytes) in regions {
        let start = (addr - first) as usize;
        out[start..start + bytes.len()].copy_from_slice(bytes);
    }
    Ok(out)
}

fn string(data: &[u8], offset: u32) -> Result<&[u8]> {
    let data = data.get(offset as usize..).ok_or("invalid string offset")?;
    Ok(&data[..data
        .iter()
        .position(|&b| b == 0)
        .ok_or("unterminated ELF string")?])
}

fn add_string(table: &mut Vec<u8>, prefix: &[u8], name: &[u8]) -> Result<u32> {
    let offset = table.len();
    if offset + prefix.len() + name.len() >= 256 << 20 {
        return Err("ELF strings exceed 256 MiB".into());
    }
    table.extend_from_slice(prefix);
    table.extend_from_slice(name);
    table.push(0);
    Ok(offset as u32)
}

fn get32(data: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(data[at..at + 4].try_into().expect("validated record"))
}
fn put32(data: &mut [u8], at: usize, value: u32) {
    data[at..at + 4].copy_from_slice(&value.to_le_bytes());
}
fn records(s: &Section<'_>, width: usize) -> Result<()> {
    if s.h.sh_entsize != width as u64 || !s.bytes.len().is_multiple_of(width) {
        return Err("invalid ELF entry size".into());
    }
    Ok(())
}

fn remap(map: &[u32], old: u32) -> Result<u32> {
    map.get(old as usize)
        .copied()
        .ok_or_else(|| "invalid ELF section reference".into())
}

fn rewrite_symbols(
    sections: &mut [Section<'_>],
    map: &[u32],
    wide: bool,
    opt: &Options,
) -> Result<()> {
    for tab in 1..sections.len() {
        let kind = sections[tab].h.sh_type;
        if map[tab] == 0 || !matches!(kind, SHT_SYMTAB | SHT_DYNSYM) {
            continue;
        }
        let stride = if wide { 24 } else { 16 };
        records(&sections[tab], stride)?;
        let si = if wide { 6 } else { 14 };
        let stridx = sections[tab].h.sh_link as usize;
        if sections
            .get(stridx)
            .is_none_or(|s| s.h.sh_type != SHT_STRTAB)
        {
            return Err("invalid symbol strings".into());
        }
        let mut new_strings = if opt.prefix.is_empty() {
            Vec::new()
        } else {
            sections[stridx].bytes.to_vec()
        };
        let mut symbols = Vec::new();
        let mut indices = Vec::new();
        let mut locals = 0u32;
        let extended = sections
            .iter()
            .position(|s| s.h.sh_type == SHT_SYMTAB_SHNDX && s.h.sh_link as usize == tab);
        let mut new_extended = Vec::new();
        if let Some(x) = extended {
            records(&sections[x], 4)?;
            if sections[x].bytes.len() / 4 != sections[tab].bytes.len() / stride {
                return Err("invalid extended symbol table".into());
            }
        }
        for (ordinal, entry) in sections[tab].bytes.chunks_exact(stride).enumerate() {
            let stored = u16::from_le_bytes([entry[si], entry[si + 1]]);
            let ordinary = stored == SHN_XINDEX || stored < SHN_LORESERVE;
            let old = if stored == SHN_XINDEX {
                get32(
                    &sections[extended.ok_or("missing extended symbol indices")?].bytes,
                    ordinal * 4,
                )
            } else {
                stored as u32
            };
            let mapped = if ordinary { remap(map, old)? } else { old };
            if ordinary && old != 0 && mapped == 0 {
                if kind == SHT_DYNSYM {
                    return Err("cannot remove a dynamic symbol's target".into());
                }
                indices.push(None);
                continue;
            }
            indices.push(Some((symbols.len() / stride) as u32));
            let base = symbols.len();
            symbols.extend_from_slice(entry);
            let output = if ordinary && mapped >= SHN_LORESERVE as u32 {
                SHN_XINDEX
            } else {
                mapped as u16
            };
            symbols[base + si..base + si + 2].copy_from_slice(&output.to_le_bytes());
            if extended.is_some() {
                new_extended.extend_from_slice(
                    &(if output == SHN_XINDEX { mapped } else { 0 }).to_le_bytes(),
                );
            }
            if entry[si - 2] >> 4 == STB_LOCAL {
                locals += 1;
            }
            let name = get32(entry, 0);
            if !opt.prefix.is_empty() && name != 0 {
                if kind == SHT_DYNSYM {
                    return Err(
                        "prefixing dynamic symbols requires rebuilding loader hashes".into(),
                    );
                }
                let new = add_string(
                    &mut new_strings,
                    opt.prefix,
                    string(&sections[stridx].bytes, name)?,
                )?;
                put32(&mut symbols, base, new);
            }
        }
        let removed = indices.iter().any(Option::is_none);
        sections[tab].bytes = Cow::Owned(symbols);
        sections[tab].h.sh_info = locals;
        if !opt.prefix.is_empty() {
            sections[stridx].bytes = Cow::Owned(new_strings);
        }
        if let Some(x) = extended {
            sections[x].bytes = Cow::Owned(new_extended);
        }
        if !removed {
            continue;
        }
        let lookup = |i: u32| {
            indices
                .get(i as usize)
                .copied()
                .flatten()
                .ok_or("reference to removed ELF symbol")
        };
        for (idx, s) in sections.iter_mut().enumerate() {
            if map[idx] == 0 || s.h.sh_link as usize != tab {
                continue;
            }
            match s.h.sh_type {
                SHT_REL | SHT_RELA => {
                    let width =
                        (if wide { 8 } else { 4 }) * (if s.h.sh_type == SHT_RELA { 3 } else { 2 });
                    records(s, width)?;
                    for r in s.bytes.to_mut().chunks_exact_mut(width) {
                        if wide {
                            put32(r, 12, lookup(get32(r, 12))?);
                        } else {
                            let info = get32(r, 4);
                            put32(r, 4, (lookup(info >> 8)? << 8) | (info & 255));
                        }
                    }
                }
                SHT_GROUP => s.h.sh_info = lookup(s.h.sh_info)?,
                SHT_SYMTAB_SHNDX => (),
                _ => return Err("unsupported symbol-indexed ELF section".into()),
            }
        }
    }
    Ok(())
}

fn write_word(out: &mut [u8], offset: usize, wide: bool, n: u64) -> Result<()> {
    if wide {
        out[offset..offset + 8].copy_from_slice(&n.to_le_bytes());
    } else {
        put32(
            out,
            offset,
            u32::try_from(n).map_err(|_| "ELF32 field overflow")?,
        );
    }
    Ok(())
}
fn append_header(out: &mut Vec<u8>, h: &SectionHeader, wide: bool) -> Result<()> {
    let start = out.len();
    grow(out, start + if wide { 64 } else { 40 })?;
    let dst = &mut out[start..];
    let w = if wide { 8 } else { 4 };
    put32(dst, 0, h.sh_name);
    put32(dst, 4, h.sh_type);
    for (i, v) in [h.sh_flags, h.sh_addr, h.sh_offset, h.sh_size]
        .into_iter()
        .enumerate()
    {
        write_word(dst, 8 + i * w, wide, v)?;
    }
    put32(dst, 8 + 4 * w, h.sh_link);
    put32(dst, 12 + 4 * w, h.sh_info);
    write_word(dst, 16 + 4 * w, wide, h.sh_addralign)?;
    write_word(dst, 16 + 5 * w, wide, h.sh_entsize)
}

pub fn convert(data: &[u8], opt: &Options) -> Result<Vec<u8>> {
    let file = crate::read_elf(data)?;
    if !file.ehdr.endianness.is_little() {
        return Err("unsupported ELF byte order".into());
    }
    let (headers, names) = file.section_headers_with_strtab().map_err(parse)?;
    let headers = headers.ok_or("missing ELF sections")?;
    let names = names.ok_or("missing ELF section names")?;
    let mut sections = Vec::with_capacity(headers.len());
    for i in 0..headers.len() {
        let h = headers.get(i).map_err(parse)?;
        let bytes = if matches!(h.sh_type, SHT_NULL | SHT_NOBITS) {
            &[][..]
        } else {
            &data[range(h.sh_offset, h.sh_size, data.len())?]
        };
        sections.push(Section {
            name: names.get_raw(h.sh_name as usize).map_err(parse)?,
            h,
            bytes: Cow::Borrowed(bytes),
        });
    }
    if opt.binary {
        return binary(&file, &sections, opt);
    }
    if !opt.only.is_empty() {
        return Err("section selection requires binary output".into());
    }
    let eh = &file.ehdr;
    let wide = eh.class == Class::ELF64;
    let shstr = if eh.e_shstrndx == SHN_XINDEX {
        sections[0].h.sh_link as usize
    } else {
        eh.e_shstrndx as usize
    };
    if sections
        .get(shstr)
        .is_none_or(|s| s.h.sh_type != SHT_STRTAB)
    {
        return Err("invalid section name table".into());
    }
    let remove_filter = NameFilter::new(&opt.remove);
    let mut keep = vec![true; sections.len()];
    for (i, s) in sections.iter().enumerate().skip(1) {
        let debug = s.name.starts_with(b".debug")
            || s.name.starts_with(b".zdebug")
            || s.name.starts_with(b".stab")
            || matches!(s.name, b".gdb_index" | b".line");
        if remove_filter.matches(s.name)
            || (opt.all || opt.debug) && debug
            || opt.all && s.h.sh_type == SHT_SYMTAB
        {
            keep[i] = false;
        }
        if opt.all && s.h.sh_type == SHT_SYMTAB && s.h.sh_link as usize != shstr {
            let j = s.h.sh_link as usize;
            if sections.get(j).is_none_or(|s| s.h.sh_type != SHT_STRTAB) {
                return Err("invalid symbol strings".into());
            }
            if !sections
                .iter()
                .any(|other| other.h.sh_link as usize == j && other.h.sh_type != SHT_SYMTAB)
            {
                keep[j] = false;
            }
        }
    }
    if !keep[shstr] {
        return Err("cannot remove the section-name table".into());
    }
    // Propagate removal through section links and relocation target references.
    let mut dependents = vec![Vec::new(); sections.len()];
    for (i, s) in sections.iter().enumerate().skip(1) {
        for index in [
            s.h.sh_link,
            if s.h.sh_flags & u64::from(SHF_INFO_LINK) != 0
                || matches!(s.h.sh_type, SHT_REL | SHT_RELA)
            {
                s.h.sh_info
            } else {
                0
            },
        ] {
            if index != 0 {
                dependents
                    .get_mut(index as usize)
                    .ok_or("invalid section link")?
                    .push(i);
            }
        }
    }
    let mut queue: Vec<_> = (1..sections.len()).filter(|&i| !keep[i]).collect();
    while let Some(i) = queue.pop() {
        for &j in &dependents[i] {
            if keep[j] {
                keep[j] = false;
                queue.push(j);
            }
        }
    }
    let mut count = 0;
    let map: Vec<u32> = keep
        .iter()
        .map(|&yes| {
            if yes {
                let n = count;
                count += 1;
                n
            } else {
                0
            }
        })
        .collect();
    rewrite_symbols(&mut sections, &map, wide, opt)?;
    let mut strings = if sections
        .iter()
        .enumerate()
        .any(|(i, s)| keep[i] && s.h.sh_link as usize == shstr)
    {
        sections[shstr].bytes.to_vec()
    } else {
        vec![0]
    };
    let mut new_names = Vec::with_capacity(sections.len());
    for s in &sections {
        let mut name = Vec::new();
        if s.h.sh_flags & u64::from(SHF_ALLOC) != 0 {
            name.extend_from_slice(opt.alloc_prefix);
        }
        name.extend_from_slice(s.name);
        new_names.push(name);
    }
    for (i, s) in sections.iter_mut().enumerate().skip(1) {
        if !keep[i] {
            continue;
        }
        if matches!(s.h.sh_type, SHT_REL | SHT_RELA) && !opt.alloc_prefix.is_empty() {
            let target = sections_name(&new_names, s.h.sh_info)?;
            let lead = if s.h.sh_type == SHT_RELA {
                &b".rela"[..]
            } else {
                &b".rel"[..]
            };
            if s.name.starts_with(lead) && target.starts_with(opt.alloc_prefix) {
                let mut name = lead.to_vec();
                name.extend_from_slice(target);
                new_names[i] = name;
            }
        }
        s.h.sh_name = add_string(&mut strings, b"", &new_names[i])?;
        s.h.sh_link = remap(&map, s.h.sh_link)?;
        if s.h.sh_flags & u64::from(SHF_INFO_LINK) != 0 || matches!(s.h.sh_type, SHT_RELA | SHT_REL)
        {
            s.h.sh_info = remap(&map, s.h.sh_info)?;
        }
        if s.h.sh_type == SHT_GROUP {
            records(s, 4)?;
            if s.bytes.len() < 4 {
                return Err("empty section group".into());
            }
            let mut group = s.bytes[..4].to_vec();
            for word in s.bytes[4..].chunks_exact(4) {
                let n = remap(&map, get32(word, 0))?;
                if n != 0 {
                    group.extend_from_slice(&n.to_le_bytes());
                }
            }
            s.bytes = Cow::Owned(group);
        }
        if opt.all {
            s.h.sh_flags &= !u64::from(SHF_GROUP);
        }
    }
    sections[shstr].bytes = Cow::Owned(strings);
    let minimum = if wide { 64 } else { 52 };
    if eh.e_ehsize as usize != minimum || eh.e_shentsize as usize != if wide { 64 } else { 40 } {
        return Err("invalid ELF header size".into());
    }
    let mut preserved = minimum;
    let mut segments = Vec::new();
    if let Some(ph) = file.segments() {
        preserved = preserved.max(
            range(
                eh.e_phoff,
                ph.len() as u64 * u64::from(eh.e_phentsize),
                data.len(),
            )?
            .end,
        );
        for p in ph {
            if p.p_filesz == 0 {
                continue;
            }
            let span = range(p.p_offset, p.p_filesz, data.len())?;
            preserved = preserved.max(span.end);
            segments.push(span);
        }
    }
    let mut out = Vec::new();
    grow(&mut out, preserved)?;
    out[..minimum].copy_from_slice(&data[..minimum]);
    if let Some(ph) = file.segments() {
        let span = range(
            eh.e_phoff,
            ph.len() as u64 * u64::from(eh.e_phentsize),
            data.len(),
        )?;
        out[span.clone()].copy_from_slice(&data[span]);
    }
    for span in &segments {
        out[span.clone()].copy_from_slice(&data[span.clone()]);
    }
    for (i, s) in sections.iter_mut().enumerate().skip(1) {
        let h = &mut s.h;
        let mapped = h.sh_size != 0
            && h.sh_type != SHT_NOBITS
            && segments
                .iter()
                .any(|r| h.sh_offset < r.end as u64 && (r.start as u64) < h.sh_offset + h.sh_size);
        if !keep[i] {
            if mapped {
                return Err("cannot remove section covered by a program segment".into());
            }
            continue;
        }
        if mapped {
            if s.bytes.len() as u64 != h.sh_size {
                return Err("cannot resize section covered by a program segment".into());
            }
            out[range(h.sh_offset, h.sh_size, preserved)?].copy_from_slice(&s.bytes);
        } else if h.sh_type != SHT_NOBITS {
            let at = aligned(out.len(), h.sh_addralign)?;
            grow(
                &mut out,
                at.checked_add(s.bytes.len()).ok_or("ELF layout overflow")?,
            )?;
            out[at..].copy_from_slice(&s.bytes);
            h.sh_offset = at as u64;
        } else if segments.is_empty() {
            h.sh_offset = aligned(out.len(), h.sh_addralign)? as u64;
        }
        if h.sh_type != SHT_NOBITS {
            h.sh_size = s.bytes.len() as u64;
        }
    }
    let shoff = aligned(out.len(), if wide { 8 } else { 4 })?;
    grow(&mut out, shoff)?;
    write_word(&mut out, if wide { 40 } else { 32 }, wide, shoff as u64)?;
    let shnum = if count >= SHN_LORESERVE as u32 {
        0
    } else {
        count as u16
    };
    let names_idx = map[shstr];
    let stored_names = if names_idx >= SHN_LORESERVE as u32 {
        SHN_XINDEX
    } else {
        names_idx as u16
    };
    let at = if wide { 60 } else { 48 };
    out[at..at + 2].copy_from_slice(&shnum.to_le_bytes());
    out[at + 2..at + 4].copy_from_slice(&stored_names.to_le_bytes());
    sections[0].h.sh_size = if shnum == 0 { count as u64 } else { 0 };
    sections[0].h.sh_link = if stored_names == SHN_XINDEX {
        names_idx
    } else {
        0
    };
    for (s, k) in sections.iter().zip(keep) {
        if k {
            append_header(&mut out, &s.h, wide)?;
        }
    }
    Ok(out)
}
fn sections_name(names: &[Vec<u8>], index: u32) -> Result<&[u8]> {
    names
        .get(index as usize)
        .map(Vec::as_slice)
        .ok_or_else(|| "invalid relocation target".into())
}
