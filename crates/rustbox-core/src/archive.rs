//! Deterministic GNU thin archives used by Kbuild.
use alloc::{string::String, vec::Vec};

pub const MAX_BYTES: usize = 1 << 30;
const MAGIC: &[u8] = b"!<thin>\n";
const EMPTY: &[u8] = b"!<arch>\n";

#[derive(Clone)]
pub struct Member {
    pub name: Vec<u8>,
    pub size: u64,
    pub contents: Option<Vec<u8>>,
}

pub struct Archive {
    pub indexed: bool,
    pub members: Vec<Member>,
}

#[derive(Default)]
pub struct SymbolIndex {
    pub names: Vec<u8>,
    pub members: Vec<u32>,
}

impl SymbolIndex {
    #[inline]
    pub fn payload_len(&self) -> Option<usize> {
        self.members
            .len()
            .checked_mul(4)
            .and_then(|n| n.checked_add(4))
            .and_then(|n| n.checked_add(self.names.len()))
    }
}

fn number(field: &[u8]) -> Result<usize, String> {
    let text = core::str::from_utf8(field)
        .map_err(|_| "non-ASCII archive header")?
        .trim();
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid archive size".into());
    }
    text.parse().map_err(|_| "archive size overflow".into())
}

fn payload<'a>(data: &'a [u8], at: &mut usize, size: usize) -> Result<&'a [u8], String> {
    let end = at.checked_add(size).ok_or("archive offset overflow")?;
    let bytes = data.get(*at..end).ok_or("truncated archive member")?;
    *at = end.checked_add(size & 1).ok_or("archive offset overflow")?;
    if *at > data.len() {
        return Err("truncated archive padding".into());
    }
    Ok(bytes)
}

pub fn parse(data: &[u8]) -> Result<Archive, String> {
    let mut members = Vec::new();
    let start = walk(data, &mut |_, name, size, contents| {
        members
            .try_reserve(1)
            .map_err(|_| "archive member table exceeds memory budget")?;
        members.push(Member {
            name: name.to_vec(),
            size,
            contents: contents.map(<[u8]>::to_vec),
        });
        Ok(())
    })?;
    Ok(Archive {
        indexed: start != MAGIC.len(),
        members,
    })
}

// Return the first byte after the leading GNU map. All subsequent member bytes can be preserved.
pub fn walk<'a>(
    data: &'a [u8],
    visit: &mut dyn FnMut(usize, &'a [u8], u64, Option<&'a [u8]>) -> Result<(), String>,
) -> Result<usize, String> {
    let regular = data.starts_with(EMPTY);
    if !regular && !data.starts_with(MAGIC) {
        return Err("expected GNU archive".into());
    }
    let mut at = MAGIC.len();
    let mut names: Option<&[u8]> = None;
    let mut body = at;
    let mut name_bytes = 0usize;
    while at < data.len() {
        let member_offset = at;
        let header = data.get(at..at + 60).ok_or("truncated archive header")?;
        if &header[58..] != b"`\n" {
            return Err("invalid archive header trailer".into());
        }
        at += 60;
        let raw = header[..16]
            .split(|&b| b == b' ')
            .next()
            .unwrap_or_default();
        let size = number(&header[48..58])?;
        if matches!(raw, b"/" | b"/SYM64/") {
            if member_offset != MAGIC.len() {
                return Err("misplaced archive symbol index".into());
            }
            payload(data, &mut at, size)?;
            body = at;
            continue;
        }
        if raw.starts_with(b"#1/") || raw.starts_with(b"__.SYMDEF") {
            return Err("BSD archive format is unsupported".into());
        }
        if raw == b"//" {
            names = Some(payload(data, &mut at, size)?);
            continue;
        }
        let name = if let Some(offset) = raw.strip_prefix(b"/") {
            let offset = number(offset)?;
            let table = names.ok_or("archive name precedes name table")?;
            let tail = table
                .get(offset..)
                .ok_or("archive name offset out of range")?;
            let end = tail
                .windows(2)
                .position(|pair| pair == b"/\n")
                .ok_or("unterminated archive name")?;
            &tail[..end]
        } else {
            raw.strip_suffix(b"/").unwrap_or(raw)
        };
        if name.is_empty() {
            return Err("empty archive member name".into());
        }
        name_bytes = name_bytes
            .checked_add(name.len())
            .filter(|&n| n <= 128 * 1024 * 1024)
            .ok_or("archive names exceed 128 MiB")?;
        let contents = if regular {
            Some(payload(data, &mut at, size)?)
        } else {
            None
        };
        visit(member_offset, name, size as u64, contents)?;
    }
    Ok(body)
}

fn decimal(out: &mut Vec<u8>, value: u64, width: usize) -> Result<(), String> {
    let start = out.len();
    let mut digits = [0u8; 20];
    let mut value = value;
    let mut count = 0;
    loop {
        digits[19 - count] = b'0' + (value % 10) as u8;
        count += 1;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    if count > width {
        return Err("archive header field overflow".into());
    }
    out.extend_from_slice(&digits[20 - count..]);
    out.resize(start + width, b' ');
    Ok(())
}

fn header(out: &mut Vec<u8>, name: &[u8], size: u64, special: bool) -> Result<(), String> {
    if name.len() > 16 {
        return Err("archive header name too long".into());
    }
    let start = out.len();
    out.extend_from_slice(name);
    out.resize(start + 16, b' ');
    if special && name == b"//" {
        out.resize(out.len() + 12 + 6 + 6 + 8, b' ');
    } else {
        decimal(out, 0, 12)?;
        decimal(out, 0, 6)?;
        decimal(out, 0, 6)?;
        decimal(out, if special { 0 } else { 644 }, 8)?;
    }
    decimal(out, size, 10)?;
    out.extend_from_slice(b"`\n");
    Ok(())
}

/// Validate and encode every header before modifying the output.
/// Keep each regular member in its original allocation.
pub fn write(
    members: Vec<Member>,
    symbols: &SymbolIndex,
    indexed: bool,
) -> Result<Vec<Vec<u8>>, String> {
    if members.is_empty() {
        return Ok(alloc::vec![EMPTY.to_vec()]);
    }
    let mut table = Vec::new();
    let regular = members[0].contents.is_some();
    let mut references = Vec::new();
    references
        .try_reserve_exact(members.len())
        .map_err(|_| "archive member table exceeds memory budget")?;
    for member in &members {
        if member.contents.is_some() != regular {
            return Err("cannot mix regular and thin archive members".into());
        }
        if regular && member.name.len() <= 15 && !member.name.contains(&b' ') {
            references.push(None);
            continue;
        }
        let offset = table.len();
        table.extend_from_slice(&member.name);
        table.extend_from_slice(b"/\n");
        references.push(Some(offset));
    }
    if symbols.members.iter().any(|&m| (m as usize) >= members.len())
        || (!symbols.members.is_empty() && !symbols.names.ends_with(&[0]))
        || symbols.names.iter().filter(|&&b| b == 0).count() != symbols.members.len()
    {
        return Err("invalid archive index symbol".into());
    }
    let symbol_bytes = symbols.payload_len().ok_or("archive index overflow")?;
    if symbols.members.len() > u32::MAX as usize || symbol_bytes > 128 * 1024 * 1024 {
        return Err("archive index exceeds 128 MiB".into());
    }
    let stored_symbol_bytes = symbol_bytes + (symbol_bytes & 1);
    let index_span = if indexed { 60 + stored_symbol_bytes } else { 0 };
    let stored_table_bytes = table.len() + (table.len() & 1);
    let table_span = if table.is_empty() {
        0
    } else {
        60 + stored_table_bytes
    };
    let members_at = MAGIC
        .len()
        .checked_add(index_span)
        .and_then(|n| n.checked_add(table_span))
        .ok_or("archive layout overflow")?;
    let mut offsets = Vec::with_capacity(members.len());
    let mut total = members_at;
    for member in &members {
        offsets.push(total);
        let len = member.contents.as_ref().map_or(0, Vec::len);
        total = total
            .checked_add(60 + (len & 1))
            .and_then(|n| n.checked_add(len))
            .ok_or("archive layout overflow")?;
    }
    if total > MAX_BYTES {
        return Err("archive output exceeds 1 GiB".into());
    }
    let mut chunks = Vec::new();
    chunks.try_reserve_exact(if regular { 2 * members.len() + 1 } else { 1 })
        .map_err(|_| "archive member table exceeds memory budget")?;
    let mut out = Vec::new();
    out.try_reserve_exact(if regular { members_at + 60 } else { total })
        .map_err(|_| "archive output exceeds memory budget")?;
    out.extend_from_slice(if regular { EMPTY } else { MAGIC });
    if indexed {
        emit_index(&mut out, stored_symbol_bytes, symbols, &offsets)?;
    }
    if !table.is_empty() {
        header(&mut out, b"//", stored_table_bytes as u64, true)?;
        table.resize(stored_table_bytes, b'\n');
        out.extend_from_slice(&table);
    }
    for (member, reference) in members.into_iter().zip(references) {
        let mut ref_buf = [b' '; 16];
        let name: &[u8] = if let Some(offset) = reference {
            ref_buf[0] = b'/';
            let mut n = offset;
            let mut digits = [0u8; 20];
            let mut pos = digits.len();
            if n == 0 {
                pos -= 1;
                digits[pos] = b'0';
            } else {
                while n > 0 {
                    pos -= 1;
                    digits[pos] = b'0' + (n % 10) as u8;
                    n /= 10;
                }
            }
            let d = &digits[pos..];
            if 1 + d.len() > 16 {
                return Err("archive field overflow".into());
            }
            ref_buf[1..1 + d.len()].copy_from_slice(d);
            &ref_buf[..1 + d.len()]
        } else {
            let len = member.name.len();
            if len + 1 > 16 {
                return Err("archive field overflow".into());
            }
            ref_buf[..len].copy_from_slice(&member.name);
            ref_buf[len] = b'/';
            &ref_buf[..len + 1]
        };
        header(&mut out, name, member.size, false)?;
        if let Some(contents) = member.contents {
            if member.size != contents.len() as u64 {
                return Err("archive member changed size".into());
            }
            chunks.push(core::mem::take(&mut out));
            chunks.push(contents);
            if member.size % 2 != 0 {
                out.push(b'\n');
            }
        }
    }
    if !out.is_empty() {
        chunks.push(out);
    }
    Ok(chunks)
}

fn emit_index(
    out: &mut Vec<u8>,
    size: usize,
    symbols: &SymbolIndex,
    offsets: &[usize],
) -> Result<(), String> {
    header(out, b"/", size as u64, true)?;
    let start = out.len();
    out.extend_from_slice(
        &u32::try_from(symbols.members.len())
            .map_err(|_| "archive index overflow")?
            .to_be_bytes(),
    );
    for &member in &symbols.members {
        let offset = u32::try_from(offsets[member as usize])
            .map_err(|_| "archive requires a 64-bit index")?;
        out.extend_from_slice(&offset.to_be_bytes());
    }
    out.extend_from_slice(&symbols.names);
    out.resize(start + size, 0);
    Ok(())
}

pub fn reindex(
    data: &[u8],
    mut load: impl FnMut(&[u8]) -> Result<Vec<u8>, String>,
) -> Result<Vec<u8>, String> {
    let mut symbols = SymbolIndex::default();
    let mut offsets = Vec::new();
    let mut has_object = false;
    let body = walk(data, &mut |offset, name, _, contents| {
        let external;
        let bytes = if let Some(bytes) = contents {
            bytes
        } else {
            external = load(name)?;
            &external
        };
        let member = u32::try_from(offsets.len()).map_err(|_| "archive index too large")?;
        if crate::symbols::archive_index_symbols(bytes, member, &mut symbols)? {
            has_object = true;
            if symbols.payload_len().is_none_or(|n| n > 128 << 20) {
                return Err("archive index too large".into());
            }
        }
        offsets.push(offset);
        Ok(())
    })?;
    let mut out = data[..MAGIC.len()].to_vec();
    if has_object {
        let mut size = symbols.payload_len().ok_or("archive index too large")?;
        size += size & 1;
        for offset in &mut offsets {
            *offset = *offset - body + MAGIC.len() + 60 + size;
        }
        emit_index(&mut out, size, &symbols, &offsets)?;
    }
    out.extend_from_slice(&data[body..]);
    Ok(out)
}

/// Transform regular member payloads while retaining names, modes and GNU long-name references.
pub fn edit_members(
    data: &[u8],
    strip_all: bool,
    mut edit: impl FnMut(&[u8]) -> Result<Vec<u8>, String>,
) -> Result<Vec<u8>, String> {
    if !data.starts_with(EMPTY) {
        return Err("expected regular GNU archive".into());
    }
    let mut first_offset: Option<usize> = None;
    let mut cursor = 0usize;
    let mut members_buf = Vec::new();
    let mut symbols = SymbolIndex::default();
    let mut rel_offsets = Vec::new();
    let mut has_object = false;
    let map_end = walk(data, &mut |offset, _, size, contents| {
        let input = contents.ok_or("missing regular member payload")?;
        let bytes = edit(input)?;
        let gap = match first_offset {
            Some(_) => offset - cursor,
            None => {
                first_offset = Some(offset);
                0
            }
        };
        if members_buf
            .len()
            .checked_add(bytes.len() + gap + 60)
            .is_none_or(|n| n > MAX_BYTES)
        {
            return Err("edited archive exceeds 1 GiB".into());
        }
        if gap > 0 {
            members_buf.extend_from_slice(&data[cursor..offset]);
        }
        let member_rel = members_buf.len();
        if !strip_all {
            let member_idx =
                u32::try_from(rel_offsets.len()).map_err(|_| "archive index too large")?;
            if crate::symbols::archive_index_symbols(&bytes, member_idx, &mut symbols)? {
                has_object = true;
                if symbols.payload_len().is_none_or(|n| n > 128 << 20) {
                    return Err("archive index too large".into());
                }
            }
            rel_offsets.push(member_rel);
        }
        members_buf.extend_from_slice(&data[offset..offset + 48]);
        decimal(&mut members_buf, bytes.len() as u64, 10)?;
        members_buf.extend_from_slice(b"`\n");
        members_buf.extend_from_slice(&bytes);
        if bytes.len() % 2 != 0 {
            members_buf.push(b'\n');
        }
        cursor = offset + 60 + size as usize + (size as usize & 1);
        Ok(())
    })?;
    let pre_first = match first_offset {
        Some(fo) => &data[map_end..fo],
        None => &data[map_end..],
    };
    let post_last = match first_offset {
        Some(_) => &data[cursor..],
        None => &[][..],
    };
    let rebuild_index = !strip_all && map_end != EMPTY.len() && has_object;
    let stored_index = if rebuild_index {
        let index_size = symbols.payload_len().ok_or("archive index too large")?;
        index_size + (index_size & 1)
    } else {
        0
    };
    let total = EMPTY
        .len()
        .checked_add(if rebuild_index { 60 + stored_index } else { 0 })
        .and_then(|n| n.checked_add(pre_first.len()))
        .and_then(|n| n.checked_add(members_buf.len()))
        .and_then(|n| n.checked_add(post_last.len()))
        .filter(|&n| n <= MAX_BYTES)
        .ok_or("edited archive exceeds 1 GiB")?;
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(EMPTY);
    if rebuild_index {
        let base = EMPTY.len() + 60 + stored_index + pre_first.len();
        for off in &mut rel_offsets {
            *off += base;
        }
        emit_index(&mut out, stored_index, &symbols, &rel_offsets)?;
    }
    out.extend_from_slice(pre_first);
    out.extend_from_slice(&members_buf);
    out.extend_from_slice(post_last);
    Ok(out)
}

pub fn stamp_index(data: &mut [u8], stamp: u64) -> Result<(), String> {
    let header = data.get_mut(8..68).ok_or("archive has no symbol index")?;
    let name = header[..16].split(|&b| b == b' ').next();
    if !matches!(name, Some(b"/" | b"/SYM64/")) || &header[58..] != b"`\n" {
        return Err("archive has no symbol index".into());
    }
    let mut date = Vec::new();
    decimal(&mut date, stamp, 12)?;
    header[16..28].copy_from_slice(&date);
    Ok(())
}
