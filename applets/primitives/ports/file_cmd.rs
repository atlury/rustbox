// SPDX-License-Identifier: GPL-3.0-or-later

//! First-principles `file(1)` binary, archive, filesystem, script, and text classifier.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use compcol::{Decoder, Status};
use elf::{
    endian::AnyEndian,
    file::{Class, FileHeader, parse_ident},
    section::SectionHeaderTable,
    segment::SegmentTable,
};
use rustbox_core::blkid_superblocks::probe_all_superblocks;
use rustbox_core::byte_io::{Endian, get_u16, get_u32, get_u64};
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::limits::ResourceBudget;
use rustbox_sys::primitives::{FileKind, Sys};

use crate::common::{current_locale, emit_stdout_exit, is_posixly_correct, write_stdout_checked};

const DEFAULT_READ_LIMIT: usize = 1024 * 1024;
const PT_DYNAMIC: u32 = 2;
const PT_INTERP: u32 = 3;
const PT_NOTE: u32 = 4;
const SHT_SYMTAB: u32 = 2;
const SHT_NOTE: u32 = 7;

const EXCL_COMPRESS: u32 = 1 << 0;
const EXCL_TAR: u32 = 1 << 1;
const EXCL_ELF: u32 = 1 << 2;
const EXCL_TEXT: u32 = 1 << 3;
const EXCL_JSON: u32 = 1 << 4;
const EXCL_ENCODING: u32 = 1 << 5;

#[derive(Clone, Copy, PartialEq, Eq)]
enum MimeMode {
    Human,
    MimeFull,
    MimeType,
    MimeEncoding,
}

struct Classification {
    desc: String,
    mime_type: &'static str,
    charset: &'static str,
}

impl Classification {
    fn binary(desc: impl Into<String>, mime_type: &'static str) -> Self {
        Self { desc: desc.into(), mime_type, charset: "binary" }
    }

    fn text(desc: impl Into<String>, mime_type: &'static str, charset: &'static str) -> Self {
        Self { desc: desc.into(), mime_type, charset }
    }

    fn render(&self, mode: MimeMode) -> String {
        match mode {
            MimeMode::Human => self.desc.clone(),
            MimeMode::MimeFull => format!("{}; charset={}", self.mime_type, self.charset),
            MimeMode::MimeType => self.mime_type.to_string(),
            MimeMode::MimeEncoding => self.charset.to_string(),
        }
    }
}

fn exclude_bit(name: &[u8]) -> Option<u32> {
    match name {
        b"compress" => Some(EXCL_COMPRESS),
        b"tar" => Some(EXCL_TAR),
        b"elf" => Some(EXCL_ELF),
        b"text" => Some(EXCL_TEXT),
        b"json" => Some(EXCL_JSON),
        b"encoding" => Some(EXCL_ENCODING),
        _ => None,
    }
}

fn parse_dec_usize(s: &[u8]) -> Option<usize> {
    if s.is_empty() {
        return None;
    }
    let mut v = 0usize;
    for &b in s {
        if !b.is_ascii_digit() {
            return None;
        }
        v = v.checked_mul(10)?.checked_add((b - b'0') as usize)?;
    }
    Some(v)
}

fn read_fd_bounded(sys: &mut Sys, fd: i32, max_bytes: usize) -> Result<Vec<u8>, i32> {
    let mut out = Vec::new();
    let mut chunk = [0u8; 16384];
    while out.len() < max_bytes {
        let want = (max_bytes - out.len()).min(chunk.len());
        match sys.read_fd(fd, &mut chunk[..want]) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&chunk[..n]),
            Err(e) => return Err(e),
        }
    }
    Ok(out)
}

fn read_list_file_bounded(
    sys: &mut Sys,
    path: &[u8],
    max_bytes: usize,
    follow_symlinks: bool,
) -> Result<Vec<u8>, i32> {
    if path == b"-" {
        return read_fd_bounded(sys, 0, max_bytes);
    }
    let flags = rustbox_sys::primitives::DD_O_NONBLOCK
        | if follow_symlinks { 0 } else { rustbox_sys::primitives::DD_O_NOFOLLOW };
    let fd = sys.open_dd_input_flags(path, flags)?;
    if let Ok(st) = sys.fstat_fd(fd) && (st.st_mode & 0o170000) != 0o100000 {
        let _ = sys.close_fd(fd);
        return Err(22);
    }
    let res = read_fd_bounded(sys, fd, max_bytes);
    let _ = sys.close_fd(fd);
    res
}

fn elf_machine_name(e_machine: u16) -> &'static str {
    match e_machine {
        2 | 18 | 43 => "SPARC",
        3 => "Intel 80386",
        8 => "MIPS",
        20 => "PowerPC or cisco 4500",
        21 => "64-bit PowerPC or cisco 7500",
        22 => "IBM S/390",
        40 => "ARM",
        62 => "x86-64",
        183 => "ARM aarch64",
        243 => "UCB RISC-V",
        247 => "Linux BPF",
        258 => "LoongArch",
        _ => "unknown architecture",
    }
}

fn elf_osabi_name(osabi: u8) -> &'static str {
    match osabi {
        0 => "SYSV",
        3 => "GNU/Linux",
        9 => "FreeBSD",
        255 => "standalone",
        _ => "UNIX",
    }
}

fn find_gnu_build_id(note_bytes: &[u8], endian: Endian) -> Option<String> {
    let mut pos = 0usize;
    while pos + 12 <= note_bytes.len() {
        let namesz = get_u32(note_bytes, pos, endian)? as usize;
        let descsz = get_u32(note_bytes, pos + 4, endian)? as usize;
        let ntype = get_u32(note_bytes, pos + 8, endian)?;
        pos += 12;
        let (na, da) = ((namesz + 3) & !3, (descsz + 3) & !3);
        if pos.saturating_add(na).saturating_add(da) > note_bytes.len() {
            break;
        }
        let name = &note_bytes[pos..pos + namesz];
        let desc = &note_bytes[pos + na..pos + na + descsz];
        pos += na + da;
        if ntype == 3 && (name == b"GNU\0" || name == b"GNU") && !desc.is_empty() && desc.len() <= 64 {
            let kind = match desc.len() {
                20 => "sha1",
                16 => "md5/uuid",
                32 => "sha256",
                _ => "xxHash",
            };
            let mut hex = Vec::with_capacity(desc.len() * 2);
            rustbox_core::digest::append_hex_lower(&mut hex, desc);
            return Some(format!("BuildID[{kind}]={}", String::from_utf8_lossy(&hex)));
        }
    }
    None
}

// A static PIE can have PT_DYNAMIC far beyond the prefix used for magic tests.
// Continue on the same regular file, keeping only the requested table in memory.
fn dynamic_tail((sys, fd): (&mut Sys, i32), buf: &[u8], off: usize, size: usize) -> Option<Vec<u8>> {
    let mut skip = off.saturating_sub(buf.len());
    if skip > 4 * DEFAULT_READ_LIMIT || size > 65536 {
        return None;
    }
    let mut data = buf.get(off..).unwrap_or_default().to_vec();
    let mut scratch = [0; 16384];
    while skip != 0 || data.len() < size {
        let n = (if skip != 0 { skip } else { size - data.len() }).min(scratch.len());
        match sys.read_fd(fd, &mut scratch[..n]).ok()? {
            0 => return None,
            got if skip != 0 => skip -= got,
            got => data.extend_from_slice(&scratch[..got]),
        }
    }
    Some(data)
}

fn classify_elf(buf: &[u8], file: Option<(&mut Sys, i32)>) -> Option<Classification> {
    let ident = parse_ident::<AnyEndian>(buf.get(..16)?).ok()?;
    let wide = ident.1 == Class::ELF64;
    let hdr = FileHeader::parse_tail(ident, buf.get(16..if wide { 64 } else { 52 })?).ok()?;
    let bits = if wide { "64-bit" } else { "32-bit" };
    let (end, endian) = match hdr.endianness {
        AnyEndian::Little => ("LSB", Endian::Little),
        AnyEndian::Big => ("MSB", Endian::Big),
    };
    let slice = |off: u64, len: u64| buf.get(off as usize..off.saturating_add(len) as usize).unwrap_or_default();
    let table = |off: u64, size: u16, count: u16, want: u16| {
        if off > 0 && size == want { slice(off, size as u64 * count as u64) } else { &[] }
    };
    let phdrs = SegmentTable::new(hdr.endianness, hdr.class, table(hdr.e_phoff, hdr.e_phentsize, hdr.e_phnum, if wide { 56 } else { 32 }));
    let shdrs = SectionHeaderTable::new(hdr.endianness, hdr.class, table(hdr.e_shoff, hdr.e_shentsize, hdr.e_shnum, if wide { 64 } else { 40 }));
    let has_interp = phdrs.iter().any(|p| p.p_type == PT_INTERP);
    let dynamic = phdrs.iter().find(|p| p.p_type == PT_DYNAMIC);
    let (mut pie, mut needed) = (false, false);
    let mut tail = None;
    let entries = dynamic.as_ref().and_then(|p| {
        let off = p.p_offset as usize;
        let size = p.p_filesz as usize;
        if let Some(data) = buf.get(off..off.checked_add(size)?) {
            return Some(data);
        }
        if has_interp { return None; }
        tail = dynamic_tail(file?, buf, off, size);
        tail.as_deref()
    });
    if let Some(bytes) = entries {
        let word = if wide { 8 } else { 4 };
        let read = |entry: &[u8], pos| {
            if word == 8 { get_u64(entry, pos, endian) } else { get_u32(entry, pos, endian).map(u64::from) }
        };
        for entry in bytes.chunks_exact(word * 2) {
            match read(entry, 0) {
                Some(0) => break,
                Some(1) => needed = true,
                Some(0x6fff_fffb) => pie = read(entry, word).unwrap_or(0) & 0x0800_0000 != 0,
                _ => (),
            }
        }
    }
    let (kind_str, mime) = match hdr.e_type {
        1 => ("relocatable", "application/x-object"),
        2 => ("executable", "application/x-executable"),
        3 if pie || hdr.e_entry != 0 || has_interp => ("pie executable", "application/x-pie-executable"),
        3 => ("shared object", "application/x-sharedlib"),
        4 => ("core file", "application/x-coredump"),
        _ => ("object", "application/x-object"),
    };
    let mut desc = format!(
        "ELF {bits} {end} {kind_str}, {}, version {} ({})",
        elf_machine_name(hdr.e_machine),
        hdr.version.max(1),
        elf_osabi_name(hdr.osabi)
    );
    if matches!(hdr.e_type, 2 | 3) {
        if pie && !has_interp && !needed {
            desc.push_str(", static-pie linked");
        } else if has_interp || entries.is_some() {
            desc.push_str(", dynamically linked");
            if let Some(ip) = phdrs.iter().find(|p| p.p_type == PT_INTERP)
                && let (Ok(s), Ok(l)) = (usize::try_from(ip.p_offset), usize::try_from(ip.p_filesz))
                && let Some(raw) = buf.get(s..s.saturating_add(l))
            {
                let nul = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
                let interp = String::from_utf8_lossy(&raw[..nul]);
                if !interp.is_empty() {
                    desc.push_str(&format!(", interpreter {interp}"));
                }
            }
        } else if dynamic.is_none() {
            desc.push_str(", statically linked");
        }
    }
    let note_bid = |off: u64, sz: u64| -> Option<String> {
        let (s, l) = (usize::try_from(off).ok()?, usize::try_from(sz).ok()?);
        find_gnu_build_id(buf.get(s..s.saturating_add(l).min(s.saturating_add(4096)))?, endian)
    };
    if let Some(bid) = phdrs
        .iter()
        .filter(|p| p.p_type == PT_NOTE)
        .find_map(|p| note_bid(p.p_offset, p.p_filesz))
        .or_else(|| shdrs.iter().filter(|s| s.sh_type == SHT_NOTE).find_map(|s| note_bid(s.sh_offset, s.sh_size)))
    {
        desc.push_str(", ");
        desc.push_str(&bid);
    }
    if !shdrs.is_empty() {
        let names = shdrs.get(hdr.e_shstrndx as usize).ok().map(|h| slice(h.sh_offset, h.sh_size)).unwrap_or_default();
        if shdrs.iter().any(|s| names.get(s.sh_name as usize..).is_some_and(|n| n.starts_with(b".debug_") || n.starts_with(b".zdebug_"))) {
            desc.push_str(", with debug_info");
        }
        if matches!(hdr.e_type, 2 | 3) {
            desc.push_str(if shdrs.iter().any(|s| s.sh_type == SHT_SYMTAB) { ", not stripped" } else { ", stripped" });
        }
    } else if matches!(hdr.e_type, 2 | 3) && hdr.e_shnum == 0 {
        desc.push_str(", stripped");
    }
    Some(Classification::binary(desc, mime))
}

fn is_valid_tar_header(buf: &[u8]) -> Option<&'static str> {
    if buf.len() < 512 {
        return None;
    }
    if &buf[257..263] == b"ustar\0" {
        return Some("POSIX tar archive");
    }
    if &buf[257..265] == b"ustar  \0" {
        return Some("POSIX tar archive (GNU)");
    }
    if buf[0] == 0 {
        return None;
    }
    let mut trimmed = &buf[148..156];
    while let Some((&first, rest)) = trimmed.split_first() && (first == b' ' || first == 0) {
        trimmed = rest;
    }
    let (mut digits, mut stored) = (0usize, 0u32);
    for &b in trimmed {
        if (b'0'..=b'7').contains(&b) {
            stored = stored.checked_mul(8)?.checked_add(u32::from(b - b'0'))?;
            digits += 1;
        } else if b == b' ' || b == 0 {
            break;
        } else {
            return None;
        }
    }
    if digits == 0 {
        return None;
    }
    let (mut unsigned_sum, mut signed_sum) = (0u32, 0i32);
    for (idx, &b) in buf[..512].iter().enumerate() {
        let eb = if (148..156).contains(&idx) { b' ' } else { b };
        unsigned_sum += u32::from(eb);
        signed_sum += i32::from(eb as i8);
    }
    (stored == unsigned_sum || stored as i32 == signed_sum).then_some("tar archive")
}

fn try_gzip_peek(buf: &[u8], max_out: usize, budget: &mut ResourceBudget) -> Option<Vec<u8>> {
    if buf.len() < 10 || &buf[..3] != b"\x1f\x8b\x08" {
        return None;
    }
    let flg = buf[3];
    let mut pos = 10usize;
    if flg & 0x04 != 0 {
        let xlen = u16::from_le_bytes(buf.get(pos..pos + 2)?.try_into().ok()?) as usize;
        pos = pos.saturating_add(2 + xlen);
    }
    for bit in [0x08u8, 0x10u8] {
        if flg & bit != 0 {
            pos += buf.get(pos..)?.iter().position(|&b| b == 0)? + 1;
        }
    }
    if flg & 0x02 != 0 {
        pos = pos.saturating_add(2);
    }
    let stream = buf.get(pos..)?;
    let limit = max_out.min(65536);
    let mut dec = compcol::deflate::Decoder::new();
    let (mut v, mut chunk, mut consumed) = (Vec::new(), [0u8; 4096], 0usize);
    loop {
        let (p, status) = dec.decode(&stream[consumed..], &mut chunk).ok()?;
        consumed += p.consumed;
        if v.len().saturating_add(p.written) > limit {
            return None;
        }
        v.extend_from_slice(&chunk[..p.written]);
        match status {
            Status::StreamEnd => break,
            Status::OutputFull => continue,
            Status::InputEmpty => return None,
        }
    }
    budget.record_io_and_check_ratio(pos.saturating_add(consumed).max(1) as u64, v.len() as u64).ok()?;
    Some(v)
}

fn try_bzip2_peek(src: &[u8], budget: &mut ResourceBudget) -> Option<Vec<u8>> {
    if src.is_empty() {
        return None;
    }
    let max_out = usize::try_from(budget.max_item_bytes).unwrap_or(usize::MAX);
    let mut dec = compcol::bzip2::Decoder::new();
    dec.set_output_limit(max_out as u64);
    let (mut out, mut chunk, mut consumed) = (Vec::new(), [0u8; 8192], 0usize);
    loop {
        let (p, status) = dec.decode(&src[consumed..], &mut chunk).ok()?;
        consumed += p.consumed;
        if out.len().saturating_add(p.written) > max_out {
            return None;
        }
        if p.consumed > 0 || p.written > 0 {
            budget.record_io_and_check_ratio(p.consumed as u64, p.written as u64).ok()?;
        }
        out.extend_from_slice(&chunk[..p.written]);
        match status {
            Status::StreamEnd => return (consumed == src.len()).then_some(out),
            Status::OutputFull => continue,
            Status::InputEmpty => break,
        }
    }
    loop {
        let (p, status) = dec.finish(&mut chunk).ok()?;
        if out.len().saturating_add(p.written) > max_out {
            return None;
        }
        if p.written > 0 {
            budget.record_io_and_check_ratio(0, p.written as u64).ok()?;
            out.extend_from_slice(&chunk[..p.written]);
        }
        if status == Status::StreamEnd {
            return (consumed == src.len()).then_some(out);
        }
    }
}

fn validate_bounded_json(buf: &[u8], max_nesting: usize) -> bool {
    let skip_ws = |mut p: usize| -> usize {
        while p < buf.len() && matches!(buf[p], b' ' | b'\t' | b'\r' | b'\n') {
            p += 1;
        }
        p
    };
    let mut pos = skip_ws(if buf.starts_with(b"\xef\xbb\xbf") { 3 } else { 0 });
    if pos >= buf.len() || !matches!(buf[pos], b'{' | b'[') {
        return false;
    }
    let parse_str = |mut p: usize| -> Option<usize> {
        if buf.get(p) != Some(&b'"') {
            return None;
        }
        p += 1;
        while p < buf.len() {
            match buf[p] {
                b'"' => return Some(p + 1),
                b'\\' => {
                    p += 1;
                    let esc = *buf.get(p)?;
                    if esc == b'u' {
                        if p + 4 >= buf.len() || !buf[p + 1..=p + 4].iter().all(|c| c.is_ascii_hexdigit()) {
                            return None;
                        }
                        p += 5;
                    } else if matches!(esc, b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't') {
                        p += 1;
                    } else {
                        return None;
                    }
                }
                c if c < 0x20 => return None,
                _ => p += 1,
            }
        }
        None
    };
    let parse_num = |mut p: usize| -> Option<usize> {
        if buf.get(p) == Some(&b'-') {
            p += 1;
        }
        match buf.get(p)? {
            b'0' => p += 1,
            b'1'..=b'9' => {
                p += 1;
                while p < buf.len() && buf[p].is_ascii_digit() {
                    p += 1;
                }
            }
            _ => return None,
        }
        if buf.get(p) == Some(&b'.') {
            p += 1;
            if !buf.get(p).is_some_and(|c| c.is_ascii_digit()) {
                return None;
            }
            while p < buf.len() && buf[p].is_ascii_digit() {
                p += 1;
            }
        }
        if matches!(buf.get(p), Some(b'e' | b'E')) {
            p += 1;
            if matches!(buf.get(p), Some(b'+' | b'-')) {
                p += 1;
            }
            if !buf.get(p).is_some_and(|c| c.is_ascii_digit()) {
                return None;
            }
            while p < buf.len() && buf[p].is_ascii_digit() {
                p += 1;
            }
        }
        Some(p)
    };
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum JState { Value, ObjKeyOrEnd, ObjKey, AfterValue }
    let mut stack: Vec<bool> = Vec::new();
    let mut state = JState::Value;
    loop {
        pos = skip_ws(pos);
        match state {
            JState::Value => match buf.get(pos).copied() {
                Some(b'{') if stack.len() < max_nesting => {
                    stack.push(true);
                    pos += 1;
                    state = JState::ObjKeyOrEnd;
                }
                Some(b'[') if stack.len() < max_nesting => {
                    stack.push(false);
                    pos = skip_ws(pos + 1);
                    if buf.get(pos) == Some(&b']') {
                        pos += 1;
                        stack.pop();
                        state = JState::AfterValue;
                    } else {
                        state = JState::Value;
                    }
                }
                Some(b'"') => {
                    let Some(np) = parse_str(pos) else { return false };
                    pos = np;
                    state = JState::AfterValue;
                }
                Some(b'-' | b'0'..=b'9') => {
                    let Some(np) = parse_num(pos) else { return false };
                    pos = np;
                    state = JState::AfterValue;
                }
                Some(b't') if buf.get(pos..pos + 4) == Some(b"true") => { pos += 4; state = JState::AfterValue; }
                Some(b'f') if buf.get(pos..pos + 5) == Some(b"false") => { pos += 5; state = JState::AfterValue; }
                Some(b'n') if buf.get(pos..pos + 4) == Some(b"null") => { pos += 4; state = JState::AfterValue; }
                _ => return false,
            },
            JState::ObjKeyOrEnd => {
                if buf.get(pos) == Some(&b'}') {
                    pos += 1;
                    stack.pop();
                    state = JState::AfterValue;
                } else {
                    state = JState::ObjKey;
                }
            }
            JState::ObjKey => {
                let Some(after_key) = parse_str(pos) else { return false };
                pos = skip_ws(after_key);
                if buf.get(pos) != Some(&b':') {
                    return false;
                }
                pos += 1;
                state = JState::Value;
            }
            JState::AfterValue => match (stack.last().copied(), buf.get(pos).copied()) {
                (None, _) => break,
                (Some(true), Some(b',')) => { pos += 1; state = JState::ObjKey; }
                (Some(true), Some(b'}')) | (Some(false), Some(b']')) => { pos += 1; stack.pop(); }
                (Some(false), Some(b',')) => { pos += 1; state = JState::Value; }
                _ => return false,
            },
        }
    }
    skip_ws(pos) == buf.len() && stack.is_empty()
}

fn detect_text_encoding(buf: &[u8]) -> Option<(&'static str, &'static str)> {
    let mut non_ascii = false;
    for &b in buf {
        if b == 0 || (b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r' | 0x07 | 0x08 | 0x0b | 0x0c | 0x1b)) {
            return None;
        }
        non_ascii |= b >= 0x80;
    }
    if !non_ascii {
        Some(("ASCII text", "us-ascii"))
    } else if core::str::from_utf8(buf).is_ok() {
        Some(("Unicode text, UTF-8 text", "utf-8"))
    } else if buf.iter().all(|&b| b < 0x80 || b >= 0xa0) {
        Some(("ISO-8859 text", "iso-8859-1"))
    } else {
        None
    }
}

fn classify_shebang(first_line: &[u8], enc_label: &str, charset: &'static str) -> Option<Classification> {
    let trimmed = String::from_utf8_lossy(first_line.strip_prefix(b"#!")?);
    let mut parts = trimmed.split_whitespace();
    let interp_path = parts.next()?;
    let base = interp_path.rsplit('/').next().unwrap_or(interp_path);
    let tool = if base == "env" { parts.find(|p| !p.starts_with('-')).unwrap_or("env") } else { base };
    let (label, mime) = match tool {
        "sh" | "dash" | "ash" => ("POSIX shell script", "text/x-shellscript"),
        "bash" => ("Bourne-Again shell script", "text/x-shellscript"),
        "sed" => ("sed script", "text/x-sed"),
        t if t.starts_with("python") => ("Python script", "text/x-script.python"),
        t if t.starts_with("perl") => ("Perl script", "text/x-perl"),
        t if t.ends_with("awk") => ("awk script", "text/x-awk"),
        _ => return Some(Classification::text(format!("a {interp_path} script, {enc_label} executable"), "text/plain", charset)),
    };
    Some(Classification::text(format!("{label}, {enc_label} executable"), mime, charset))
}

type MagicRow = (usize, &'static [u8], &'static str, &'static str);

const EXEC_MAGICS: &[MagicRow] = &[
    (0, b"!<arch>\n", "current ar archive", "application/x-archive"),
    (0, b"!<thin>\n", "thin ar archive", "application/x-archive"),
    (0x202, b"HdrS", "Linux kernel x86 boot executable bzImage", "application/x-linux-kernel"),
    (0x38, b"ARM\x64", "Linux kernel ARM64 boot executable Image, little-endian", "application/x-linux-kernel"),
    (0, b"\x27\x05\x19\x56", "u-boot legacy uImage", "application/octet-stream"),
    (0, b"\xd0\x0d\xfe\xed", "Device Tree Blob", "application/x-dtb"),
    (0, b"\0asm", "WebAssembly (wasm) binary module", "application/wasm"),
    (0, b"BC\xc0\xde", "LLVM IR bitcode", "application/x-llvm"),
    (0, b"\xca\xfe\xba\xbe", "compiled Java class data", "application/x-java-applet"),
];

const ARCHIVE_MAGICS: &[MagicRow] = &[
    (0, b"070701", "ASCII cpio archive (SVR4 with no CRC)", "application/x-cpio"),
    (0, b"070702", "ASCII cpio archive (SVR4 with CRC)", "application/x-cpio"),
    (0, b"070707", "ASCII cpio archive (pre-SVR4 or odc)", "application/x-cpio"),
    (0, b"\xc7\x71", "cpio archive", "application/x-cpio"),
    (0, b"\x71\xc7", "cpio archive", "application/x-cpio"),
    (0, b"PK\x03\x04", "Zip archive data", "application/zip"),
    (0, b"PK\x05\x06", "Zip archive data", "application/zip"),
    (0, b"7z\xbc\xaf\x27\x1c", "7-zip archive data", "application/x-7z-compressed"),
    (0, b"hsqs", "Squashfs filesystem, little endian", "application/x-squashfs"),
    (0, b"sqsh", "Squashfs filesystem, big endian", "application/x-squashfs"),
];

const MEDIA_MAGICS: &[MagicRow] = &[
    (510, b"\x55\xaa", "DOS/MBR boot sector", "application/octet-stream"),
    (0, b"%PDF-", "PDF document", "application/pdf"),
    (0, b"\x89PNG\r\n\x1a\n", "PNG image data", "image/png"),
    (0, b"\xff\xd8\xff", "JPEG image data", "image/jpeg"),
    (0, b"GIF87a", "GIF image data", "image/gif"),
    (0, b"GIF89a", "GIF image data", "image/gif"),
    (0, b"OggS", "Ogg data", "application/ogg"),
    (0, b"fLaC", "FLAC audio bitstream data", "audio/flac"),
    (0, b"SQLite format 3\0", "SQLite 3.x database", "application/vnd.sqlite3"),
];

fn match_magics(buf: &[u8], table: &[MagicRow]) -> Option<Classification> {
    for &(off, sig, desc, mime) in table {
        if buf.get(off..off + sig.len()) == Some(sig) {
            return Some(Classification::binary(desc, mime));
        }
    }
    None
}

fn classify_buffer(buf: &[u8], file: Option<(&mut Sys, i32)>, excl: u32, uncompress: bool, budget: &mut ResourceBudget) -> Classification {
    if buf.is_empty() {
        return Classification::binary("empty", "inode/x-empty");
    }
    if (excl & EXCL_ELF) == 0 && buf.starts_with(b"\x7fELF") && let Some(c) = classify_elf(buf, file) {
        return c;
    }
    if let Some(c) = match_magics(buf, EXEC_MAGICS) {
        return c;
    }
    if buf.len() >= 0x38 && &buf[0x30..0x36] == b"RISCV\0" {
        return Classification::binary("Linux kernel RISC-V boot executable Image", "application/x-linux-kernel");
    }
    if let Some(m) = buf.get(0..4) && matches!(m, b"\xfe\xed\xfa\xcf" | b"\xcf\xfa\xed\xfe" | b"\xfe\xed\xfa\xce" | b"\xce\xfa\xed\xfe") {
        let bits = if matches!(m, b"\xfe\xed\xfa\xcf" | b"\xcf\xfa\xed\xfe") { "64-bit" } else { "32-bit" };
        return Classification::binary(format!("Mach-O {bits} executable"), "application/x-mach-binary");
    }
    if buf.starts_with(b"MZ") {
        if let Some(pe_off) = get_u32(buf, 0x3c, Endian::Little).map(|v| v as usize)
            && buf.get(pe_off..pe_off.saturating_add(4)) == Some(b"PE\0\0")
            && let Some(magic) = get_u16(buf, pe_off + 24, Endian::Little)
        {
            let label = if magic == 0x20b {
                "PE32+ executable (x86-64), for MS Windows"
            } else {
                "PE32 executable, for MS Windows"
            };
            return Classification::binary(label, "application/vnd.microsoft.portable-executable");
        }
        return Classification::binary("MS-DOS executable", "application/x-dosexec");
    }

    if (excl & EXCL_COMPRESS) == 0 {
        if buf.starts_with(b"\x1f\x8b\x08") {
            if uncompress && let Some(inner) = try_gzip_peek(buf, budget.max_item_bytes.min(65536) as usize, budget) {
                let sub = classify_buffer(&inner, None, excl | EXCL_COMPRESS, false, budget);
                return Classification::binary(format!("{} (gzip compressed data)", sub.desc), sub.mime_type);
            }
            return Classification::binary("gzip compressed data", "application/gzip");
        }
        if buf.len() >= 4 && &buf[0..3] == b"BZh" && (b'1'..=b'9').contains(&buf[3]) {
            if uncompress && let Some(inner) = try_bzip2_peek(buf, budget) {
                let sub = classify_buffer(&inner, None, excl | EXCL_COMPRESS, false, budget);
                return Classification::binary(format!("{} (bzip2 compressed data)", sub.desc), sub.mime_type);
            }
            return Classification::binary("bzip2 compressed data", "application/x-bzip2");
        }
        const COMP_MAGICS: &[MagicRow] = &[
            (0, b"\xfd7zXZ\x00", "XZ compressed data", "application/x-xz"),
            (0, b"\x28\xb5\x2f\xfd", "Zstandard compressed data (v0.8+)", "application/zstd"),
            (0, b"\x04\x22\x4d\x18", "LZ4 compressed data (v1.4+)", "application/x-lz4"),
            (0, b"\x1f\x9d", "compress'd data", "application/x-compress"),
        ];
        if let Some(c) = match_magics(buf, COMP_MAGICS) {
            return c;
        }
    }

    if (excl & EXCL_TAR) == 0 && let Some(tar_desc) = is_valid_tar_header(buf) {
        return Classification::binary(tar_desc, "application/x-tar");
    }
    if let Some(c) = match_magics(buf, ARCHIVE_MAGICS) {
        return c;
    }

    if buf.len() > 1024 {
        let sbs = probe_all_superblocks(buf.len() as u64, true, |off, dst| {
            let Ok(start) = usize::try_from(off) else { return 0 };
            if start >= buf.len() {
                return 0;
            }
            let avail = (buf.len() - start).min(dst.len());
            dst[..avail].copy_from_slice(&buf[start..start + avail]);
            avail
        });
        if let Some(sb) = sbs.first() {
            let fs = String::from_utf8_lossy(sb.fs_type);
            let desc = match sb.fs_type {
                b"ext2" | b"ext3" | b"ext4" => format!("Linux rev 1.0 {fs} filesystem data"),
                b"swap" => "Linux swap file".to_string(),
                b"crypto_LUKS" => "LUKS encrypted file".to_string(),
                b"iso9660" => "ISO 9660 CD-ROM filesystem data".to_string(),
                _ => format!("{fs} filesystem data"),
            };
            return Classification::binary(desc, "application/octet-stream");
        }
    }

    if let Some(c) = match_magics(buf, MEDIA_MAGICS) {
        return c;
    }
    if buf.len() >= 12 && &buf[0..4] == b"RIFF" {
        if &buf[8..12] == b"WEBP" {
            return Classification::binary("RIFF (little-endian) data, Web/P image", "image/webp");
        }
        if &buf[8..12] == b"WAVE" {
            return Classification::binary("RIFF (little-endian) data, WAVE audio", "audio/x-wav");
        }
    }

    if (excl & EXCL_ENCODING) == 0 && let Some((enc_label, charset)) = detect_text_encoding(buf) {
        if (excl & EXCL_TEXT) == 0 {
            let first_line = &buf[..buf.iter().position(|&b| b == b'\n').unwrap_or(buf.len())];
            if let Some(sh) = classify_shebang(first_line, enc_label, charset) {
                return sh;
            }
            if buf.starts_with(b"-----BEGIN CERTIFICATE-----") {
                return Classification::text("PEM certificate", "application/x-pem-file", charset);
            }
            if buf.starts_with(b"-----BEGIN OPENSSH PRIVATE KEY-----") {
                return Classification::text("OpenSSH private key", "text/plain", charset);
            }
            if buf.starts_with(b"diff --git ") || (buf.starts_with(b"--- ") && buf.windows(5).any(|w| w == b"\n+++ ")) {
                return Classification::text(format!("unified diff output, {enc_label}"), "text/x-diff", charset);
            }
            let trimmed = buf.iter().position(|b| !b.is_ascii_whitespace()).map_or(&b""[..], |p| &buf[p..]);
            if trimmed.len() >= 5 && trimmed[..5].eq_ignore_ascii_case(b"<?xml") {
                return Classification::text("XML 1.0 document, ASCII text", "text/xml", charset);
            }
            if (trimmed.len() >= 14 && trimmed[..14].eq_ignore_ascii_case(b"<!doctype html"))
                || (trimmed.len() >= 5 && trimmed[..5].eq_ignore_ascii_case(b"<html"))
            {
                return Classification::text(format!("HTML document, {enc_label}"), "text/html", charset);
            }
            if (excl & EXCL_JSON) == 0 && validate_bounded_json(buf, budget.max_nesting as usize) {
                return Classification::text("JSON text data", "application/json", charset);
            }
        }
        return Classification::text(enc_label, "text/plain", charset);
    }

    Classification::binary("data", "application/octet-stream")
}

fn classify_symlink_path(sys: &mut Sys, path: &[u8]) -> Classification {
    let target = sys.readlink(path).map(|t| String::from_utf8_lossy(&t).into_owned()).unwrap_or_default();
    let prefix = if sys.stat(path, true).is_err() { "broken symbolic link to " } else { "symbolic link to " };
    Classification::binary(format!("{prefix}{target}"), "inode/symlink")
}

fn classify_mode_special(st_mode: u32, special_files: bool) -> Option<Classification> {
    let (desc, mime) = match st_mode & 0o170000 {
        0o040000 => ("directory", "inode/directory"),
        0o010000 => ("fifo (named pipe)", "inode/fifo"),
        0o140000 => ("socket", "inode/socket"),
        0o060000 if !special_files => ("block special", "inode/blockdevice"),
        0o020000 if !special_files => ("character special", "inode/chardevice"),
        _ => return None,
    };
    Some(Classification::binary(desc, mime))
}

#[allow(clippy::too_many_arguments)]
fn classify_target(
    sys: &mut Sys,
    input: Result<i32, i32>,
    path: &[u8],
    follow_symlinks: bool,
    special_files: bool,
    error_exit: bool,
    eff_max: usize,
    allow_tail: bool,
    excl: u32,
    uncompress: bool,
    budget: &mut ResourceBudget,
) -> Result<Classification, i32> {
    if path == b"-" {
        return match read_fd_bounded(sys, 0, eff_max) {
            Ok(buf) => Ok(classify_buffer(&buf, None, excl, uncompress, budget)),
            Err(e) if error_exit => Err(e),
            Err(_) => Ok(Classification::binary("cannot open", "inode/x-empty")),
        };
    }
    let fd = match input {
        Ok(f) => f,
        Err(40) if !follow_symlinks => return Ok(classify_symlink_path(sys, path)),
        Err(errno) => {
            if sys.lstat_kind(path) == Ok(FileKind::Symlink) && (!follow_symlinks || sys.stat(path, true).is_err()) {
                return Ok(classify_symlink_path(sys, path));
            }
            if sys.lstat_kind(path) == Ok(FileKind::Dir) {
                return Ok(Classification::binary("directory", "inode/directory"));
            }
            if let Ok(st) = sys.stat(path, follow_symlinks) && let Some(c) = classify_mode_special(st.st_mode, special_files) {
                return Ok(c);
            }
            if error_exit {
                return Err(errno);
            }
            let mut desc = Vec::from(&b"cannot open ("[..]);
            rustbox_core::diag::append_strerror(&mut desc, errno);
            desc.push(b')');
            return Ok(Classification::binary(String::from_utf8_lossy(&desc).into_owned(), "inode/x-empty"));
        }
    };
    let stat = sys.fstat_fd(fd);
    if let Ok(st) = &stat && let Some(c) = classify_mode_special(st.st_mode, special_files) {
        let _ = sys.close_fd(fd);
        return Ok(c);
    }
    let regular = allow_tail && stat.is_ok_and(|s| s.st_mode & 0o170000 == 0o100000);
    let result = match read_fd_bounded(sys, fd, eff_max) {
        Ok(buf) => Ok(classify_buffer(&buf, regular.then_some((&mut *sys, fd)), excl, uncompress, budget)),
        Err(e) if error_exit => Err(e),
        Err(_) => Ok(Classification::binary("cannot open", "inode/x-empty")),
    };
    let _ = sys.close_fd(fd);
    result
}

const MIME_TYPE_VAL: i32 = 256;
const MIME_ENC_VAL: i32 = 257;
const EXCL_QUIET_VAL: i32 = 258;

const FILE_SPECS: &[OptSpec<'static>] = &[
    OptSpec::flag("brief", b'b'),
    OptSpec::flag("mime", b'i'),
    OptSpec::long_flag("mime-type", MIME_TYPE_VAL),
    OptSpec::long_flag("mime-encoding", MIME_ENC_VAL),
    OptSpec::flag("dereference", b'L'),
    OptSpec::flag("no-dereference", b'h'),
    OptSpec::flag("special-files", b's'),
    OptSpec::flag("uncompress", b'z'),
    OptSpec::flag("no-pad", b'N'),
    OptSpec::flag("print0", b'0'),
    OptSpec::short_flag(b'E'),
    OptSpec::short_flag(b'v'),
    OptSpec::req("separator", b'F'),
    OptSpec::req("files-from", b'f'),
    OptSpec::req("exclude", b'e'),
    OptSpec::long_req("exclude-quiet", EXCL_QUIET_VAL),
    OptSpec::req("parameter", b'P'),
];

pub fn run_file(program_name: &[u8], args: &[&[u8]], sys: &mut Sys) -> i32 {
    let prog = short_program_name(program_name);
    let locale = current_locale(sys);
    let parsed = match parse_getopt_long(prog, args, FILE_SPECS, GetoptMode::Permute, false, locale) {
        Ok(p) => p,
        Err(err) => {
            let _ = sys.write_fd(2, &err.stderr);
            return 1;
        }
    };
    let mut follow_symlinks = is_posixly_correct(sys);
    let (mut brief, mut special_files, mut uncompress, mut nopad, mut nulsep, mut error_exit) =
        (false, false, false, false, false, false);
    let mut mime_mode = MimeMode::Human;
    let mut excl = 0u32;
    let mut bytes_max: Option<usize> = None;
    let mut separator: Vec<u8> = b":".to_vec();
    let mut files_from: Vec<Vec<u8>> = Vec::new();

    for ev in &parsed.events {
        match *ev {
            OptEvent::Help => {
                return emit_stdout_exit(
                    sys,
                    prog,
                    b"Usage: file [-bEhiLNsvz0] [-e test] [-f namefile] [-F sep] [--mime] [--mime-type] [--mime-encoding] file...\n",
                    1,
                );
            }
            OptEvent::Version => return emit_stdout_exit(sys, prog, b"file (Rustbox) 0.1.0\n", 1),
            OptEvent::Option { val, arg } => {
                let raw = arg.unwrap_or_default();
                match val {
                    x if x == b'v' as i32 => return emit_stdout_exit(sys, prog, b"file (Rustbox) 0.1.0\n", 1),
                    x if x == b'b' as i32 => brief = true,
                    x if x == b'i' as i32 => mime_mode = MimeMode::MimeFull,
                    MIME_TYPE_VAL => mime_mode = MimeMode::MimeType,
                    MIME_ENC_VAL => mime_mode = MimeMode::MimeEncoding,
                    x if x == b'L' as i32 => follow_symlinks = true,
                    x if x == b'h' as i32 => follow_symlinks = false,
                    x if x == b's' as i32 => special_files = true,
                    x if x == b'z' as i32 => uncompress = true,
                    x if x == b'N' as i32 => nopad = true,
                    x if x == b'0' as i32 => nulsep = true,
                    x if x == b'E' as i32 => error_exit = true,
                    x if x == b'F' as i32 => separator = raw.to_vec(),
                    x if x == b'f' as i32 => files_from.push(raw.to_vec()),
                    x if x == b'e' as i32 => {
                        let Some(bit) = exclude_bit(raw) else {
                            let _ = sys.write_fd(2, b"file: Invalid exclude option\n");
                            return 1;
                        };
                        excl |= bit;
                    }
                    EXCL_QUIET_VAL => {
                        if let Some(bit) = exclude_bit(raw) {
                            excl |= bit;
                        }
                    }
                    x if x == b'P' as i32 => {
                        let Some(n) = raw.strip_prefix(b"bytes=").and_then(parse_dec_usize) else {
                            return 1;
                        };
                        bytes_max = Some(n);
                    }
                    _ => {}
                }
            }
        }
    }

    let mut targets: Vec<Vec<u8>> = parsed.operands.iter().map(|s| s.to_vec()).collect();
    let mut file_budget = ResourceBudget::archive_default();
    let default_limit = if uncompress { DEFAULT_READ_LIMIT } else { 128 * 1024 };
    let eff_max = bytes_max.unwrap_or(default_limit).min(file_budget.max_item_bytes.min(usize::MAX as u64) as usize);
    let max_out_bytes = (file_budget.max_item_bytes.min(64 * 1024 * 1024)) as usize;
    if separator.len() > eff_max {
        let _ = sys.write_fd(2, b"file: separator exceeds resource budget\n");
        return 1;
    }

    for lf in &files_from {
        let Ok(list_bytes) = read_list_file_bounded(sys, lf, eff_max, follow_symlinks) else {
            let msg = format!("{}: cannot open '{}'\n", String::from_utf8_lossy(prog), String::from_utf8_lossy(lf));
            let _ = sys.write_fd(2, msg.as_bytes());
            return 1;
        };
        for line in list_bytes.split(|&b| b == b'\n') {
            if !line.is_empty() {
                targets.push(line.to_vec());
            }
        }
    }
    if targets.is_empty() {
        let _ = sys.write_fd(2, b"Usage: file [OPTION...] [FILE...]\n");
        return 1;
    }

    let flags = rustbox_sys::primitives::DD_O_NONBLOCK
        | if follow_symlinks { 0 } else { rustbox_sys::primitives::DD_O_NOFOLLOW };
    let inputs: Vec<_> = targets
        .iter()
        .map(|path| if path == b"-" { Ok(0) } else { sys.open_dd_input_flags(path, flags) })
        .collect();
    if let Err(e) = sys.start_search(&targets, follow_symlinks, false) {
        let _ = sys.write_fd(2, e.as_bytes());
        return 1;
    }

    let width = targets
        .iter()
        .map(|t| if t == b"-" { "/dev/stdin".len() } else { t.len() })
        .max()
        .unwrap_or(0)
        .min(256);
    let mut exit_code = 0i32;
    let mut out = Vec::new();

    for (target, input) in targets.iter().zip(inputs) {
        if file_budget.record_entry().is_err() {
            let _ = sys.write_fd(2, b"file: entry count exceeds resource budget\n");
            return 1;
        }
        let Ok(cls) = classify_target(
            sys, input, target, follow_symlinks, special_files, error_exit, eff_max, bytes_max.is_none(), excl, uncompress, &mut file_budget,
        ) else {
            let msg = format!("{}: cannot open '{}'\n", String::from_utf8_lossy(prog), String::from_utf8_lossy(target));
            let _ = sys.write_fd(2, msg.as_bytes());
            exit_code = 1;
            continue;
        };

        if !brief {
            let disp: &[u8] = if target == b"-" { b"/dev/stdin" } else { target };
            let pad = if nopad || width < disp.len() { 0 } else { width - disp.len() };
            let add_len = disp.len().saturating_add(usize::from(nulsep)).saturating_add(separator.len()).saturating_add(pad).saturating_add(2);
            if out.len().saturating_add(add_len) > max_out_bytes {
                let _ = sys.write_fd(2, b"file: output exceeds resource budget\n");
                return 1;
            }
            out.extend_from_slice(disp);
            if nulsep {
                out.push(0);
            }
            out.extend_from_slice(&separator);
            out.resize(out.len() + pad + 1, b' ');
        }
        let rendered = cls.render(mime_mode);
        if out.len().saturating_add(rendered.len() + 1) > max_out_bytes {
            let _ = sys.write_fd(2, b"file: output exceeds resource budget\n");
            return 1;
        }
        out.extend_from_slice(rendered.as_bytes());
        out.push(b'\n');
    }

    if let Err(rc) = write_stdout_checked(sys, prog, &out, 1) {
        return rc;
    }
    exit_code
}
