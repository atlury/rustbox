// SPDX-License-Identifier: GPL-3.0-or-later
//! Resolve requested addresses in one pass, retaining no index over other rows.
use super::{AnyEndian, Class, ElfBytes, EndianParse, Result, String, Vec, err, format, write_fd};
use alloc::collections::BTreeMap;
use elf::abi::{ET_DYN, ET_EXEC, SHF_EXECINSTR, STT_FUNC};
use gimli::{AttributeValue as Attr, EndianSlice, LittleEndian as LE};

type Reader<'a> = EndianSlice<'a, LE>;

#[derive(Default)]
struct Location<'a> {
    path: [&'a [u8]; 3],
    line: u64,
    symbol: &'a [u8],
}
type Queries<'a> = BTreeMap<u64, Location<'a>>;

fn section<'a>(elf: &ElfBytes<'a, AnyEndian>, name: &str) -> Result<&'a [u8]> {
    let Some(s) = elf.section_header_by_name(name).map_err(err)? else {
        return Ok(&[]);
    };
    let (bytes, compressed) = elf.section_data(&s).map_err(err)?;
    if compressed.is_some() {
        return Err("addr2line: compressed DWARF unsupported".into());
    }
    Ok(bytes)
}

fn dwarf_error(e: gimli::Error) -> String {
    format!("addr2line: {e}")
}
fn lines<'a>(elf: &ElfBytes<'a, AnyEndian>, queries: &mut Queries<'a>) -> Result<()> {
    let line = gimli::DebugLine::new(section(elf, ".debug_line")?, LE);
    let info = gimli::DebugInfo::new(section(elf, ".debug_info")?, LE);
    let abbrev = gimli::DebugAbbrev::new(section(elf, ".debug_abbrev")?, LE);
    let strings = gimli::DebugStr::new(section(elf, ".debug_str")?, LE);
    let names = gimli::DebugLineStr::new(section(elf, ".debug_line_str")?, LE);
    let offsets =
        gimli::DebugStrOffsets::from(Reader::new(section(elf, ".debug_str_offsets")?, LE));
    // Linkers can leave an entire dead sequence at address zero. Accept
    // only sequences starting in an executable section, including in a PIE.
    let mut code = Vec::new();
    if let Some(headers) = elf.section_headers() {
        for sh in headers {
            if sh.sh_flags & u64::from(SHF_EXECINSTR) != 0 {
                code.push(sh.sh_addr..sh.sh_addr.saturating_add(sh.sh_size))
            }
        }
    }
    let mut units = info.units();
    while let Some(unit) = units.next().map_err(dwarf_error)? {
        let abbreviations = unit.abbreviations(&abbrev).map_err(dwarf_error)?;
        let mut entries = unit.entries(&abbreviations);
        let Some(root) = entries.next_dfs().map_err(dwarf_error)? else {
            continue;
        };
        let Some(Attr::DebugLineRef(start)) = root.attr_value(gimli::DW_AT_stmt_list) else {
            continue;
        };
        let base = root.attr_value(gimli::DW_AT_str_offsets_base);
        let string = |attr: Attr<Reader<'a>>| -> Result<Reader<'a>> {
            match attr {
                Attr::String(raw) => Ok(raw),
                Attr::DebugStrRef(off) => strings.get_str(off).map_err(dwarf_error),
                Attr::DebugLineStrRef(off) => names.get_str(off).map_err(dwarf_error),
                Attr::DebugStrOffsetsIndex(i) => {
                    let Some(Attr::DebugStrOffsetsBase(base)) = base else {
                        return Err("missing string offsets base".into());
                    };
                    let off = offsets
                        .get_str_offset(unit.encoding().format, base, i)
                        .map_err(dwarf_error)?;
                    strings.get_str(off).map_err(dwarf_error)
                }
                _ => Err("unsupported DWARF path".into()),
            }
        };
        let dir = root
            .attr_value(gimli::DW_AT_comp_dir)
            .map(string)
            .transpose()?;
        let name = root.attr_value(gimli::DW_AT_name).map(string).transpose()?;
        let mut rows = line
            .program(start, unit.address_size(), dir, name)
            .map_err(dwarf_error)?
            .rows();
        let mut prev: Option<gimli::LineRow> = None;
        let mut live = false;
        while let Some((header, row)) = rows.next_row().map_err(dwarf_error)? {
            if prev.is_none() {
                live = code.iter().any(|s| s.contains(&row.address()));
            }
            // A line row applies up to the next address, excluding the end
            // sequence marker. Equal-address rows supersede each other.
            if live
                && let Some(last) = prev
                && last.address() < row.address()
            {
                for (_, out) in queries.range_mut(last.address()..row.address()) {
                    if !out.path[2].is_empty() {
                        continue;
                    }
                    let Some(file) = last.file(header) else {
                        continue;
                    };
                    let path = string(file.path_name())?.slice();
                    if !path.starts_with(b"/") {
                        let sub = file
                            .directory(header)
                            .map(string)
                            .transpose()?
                            .map_or(b"".as_slice(), |s| s.slice());
                        let root = dir.map_or(b"".as_slice(), |s| s.slice());
                        if !sub.starts_with(b"/") && sub != root {
                            out.path[0] = root
                        }
                        if sub != b"." {
                            out.path[1] = sub
                        }
                    }
                    out.path[2] = path;
                    out.line = last.line().map_or(0, |n| n.get());
                }
            }
            prev = (!row.end_sequence()).then_some(*row)
        }
    }
    Ok(())
}

fn functions<'a>(elf: &ElfBytes<'a, AnyEndian>, queries: &mut Queries<'a>) -> Result<()> {
    let table = match elf.symbol_table().map_err(err)? {
        Some(t) => t,
        None => match elf.dynamic_symbol_table().map_err(err)? {
            Some(t) => t,
            None => return Ok(()),
        },
    };
    for sym in table.0 {
        if sym.st_symtype() != STT_FUNC || sym.st_shndx == 0 {
            continue;
        }
        let end = sym.st_value.saturating_add(sym.st_size.saturating_sub(1));
        for (_, out) in queries.range_mut(sym.st_value..=end) {
            if out.symbol.is_empty() {
                out.symbol = table.1.get_raw(sym.st_name as usize).map_err(err)?
            }
        }
    }
    Ok(())
}

fn parse(arg: &[u8]) -> Result<u64> {
    let hex = arg
        .strip_prefix(b"0x")
        .or_else(|| arg.strip_prefix(b"0X"))
        .unwrap_or(arg);
    core::str::from_utf8(hex)
        .ok()
        .and_then(|s| u64::from_str_radix(s, 16).ok())
        .ok_or_else(|| "addr2line: expected hexadecimal address".into())
}

pub fn addr2line(args: &[&[u8]]) -> Result<()> {
    let mut file = b"a.out".as_slice();
    let (mut show_address, mut functions_flag, mut short, mut pretty) =
        (false, false, false, false);
    let mut addresses = Vec::new();
    let mut args = args.iter().copied();
    let mut opts = true;
    while let Some(arg) = args.next() {
        if !opts || !arg.starts_with(b"-") {
            addresses.push(parse(arg)?);
            continue;
        }
        let flags = match arg {
            b"--" => {
                opts = false;
                continue;
            }
            b"--addresses" => &b"a"[..],
            b"--functions" => b"f",
            b"--basenames" => b"s",
            b"--pretty-print" => b"p",
            b"--exe" => b"e",
            [b'-', b'-', ..] if arg.starts_with(b"--exe=") => {
                file = &arg[6..];
                continue;
            }
            [b'-', rest @ ..] if !rest.is_empty() => rest,
            _ => return Err("addr2line: bad option".into()),
        };
        for (i, &flag) in flags.iter().enumerate() {
            match flag {
                b'a' => show_address = true,
                b'f' => functions_flag = true,
                b's' => short = true,
                b'p' => pretty = true,
                b'e' => {
                    file = if i + 1 == flags.len() {
                        args.next().ok_or("missing ELF file")?
                    } else {
                        &flags[i + 1..]
                    };
                    break;
                }
                _ => return Err("addr2line: unsupported option".into()),
            }
        }
    }
    rustbox_sys::each_elf(&[file], |_, data| {
        let elf = ElfBytes::<AnyEndian>::minimal_parse(data).map_err(err)?;
        if elf.ehdr.class != Class::ELF64
            || !elf.ehdr.endianness.is_little()
            || !matches!(elf.ehdr.e_type, ET_EXEC | ET_DYN)
        {
            return Err("addr2line: expected linked little-endian ELF64".into());
        }
        if addresses.is_empty() {
            let input = rustbox_sys::primitives::read_limited(
                rustbox_sys::stream::Reader::stdin(),
                1 << 20,
            )
            .map_err(|_| "unable to read addresses (1 MiB limit)")?;
            for arg in input
                .split(u8::is_ascii_whitespace)
                .filter(|s| !s.is_empty())
            {
                addresses.push(parse(arg)?);
            }
        }
        let mut queries: Queries = addresses
            .iter()
            .map(|&a| (a, Location::default()))
            .collect();
        if functions_flag {
            functions(&elf, &mut queries)?
        }
        lines(&elf, &mut queries)?;
        let mut out = Vec::new();
        for a in &addresses {
            let loc = &queries[a];
            out.clear();
            if show_address {
                out.extend(format!("0x{a:016x}").as_bytes());
                out.extend_from_slice(if pretty { b": " } else { b"\n" });
            }
            if functions_flag {
                out.extend_from_slice(if loc.symbol.is_empty() {
                    b"??"
                } else {
                    loc.symbol
                });
                out.extend_from_slice(if !pretty {
                    b"\n"
                } else if loc.symbol.is_empty() {
                    b" "
                } else {
                    b" at "
                });
            }
            let [root, dir, name] = loc.path;
            if !short {
                for part in [root, dir] {
                    if !part.is_empty() {
                        out.extend(part);
                        if !part.ends_with(b"/") {
                            out.push(b'/')
                        }
                    }
                }
            }
            out.extend_from_slice(if name.is_empty() {
                b"??"
            } else if short {
                name.rsplit(|&b| b == b'/').next().unwrap_or(name)
            } else {
                name
            });
            out.extend(format!(":{}\n", loc.line).as_bytes());
            write_fd(1, &out)?;
        }
        Ok(())
    })
}
