// SPDX-License-Identifier: GPL-3.0-or-later

//! First-principles `file(1)` binary, archive, filesystem, script, and text classifier.
//!
//! Uses the shared elf crate and a
//! `ResourceBudget`-bounded detector covering ELF (`libtool`/`configure` contract),
//! `ar`, kernel boot images (`bzImage`, `ARM64`, `RISC-V`, `uImage`, `DTB`), PE/Mach-O/Wasm,
//! archives (`tar`, `cpio`, `zip`, `7z`), compressors (`gzip`, `xz`, `zstd`, `bzip2`, `lz4`),
//! modern Linux superblocks (`rustbox_core::blkid_superblocks`), media, scripts, diffs,
//! and depth-bounded RFC 8259 JSON.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use elf::{
    endian::AnyEndian,
    file::{Class, FileHeader, parse_ident},
    section::SectionHeaderTable,
    segment::SegmentTable,
};
use compcol::{Decoder, Status};
use rustbox_core::blkid_superblocks::probe_all_superblocks;
use rustbox_core::byte_io::{Endian, get_u16, get_u32, get_u64};
use rustbox_core::diag::short_program_name;
use rustbox_core::limits::ResourceBudget;
use rustbox_sys::primitives::{FileKind, Sys};

use crate::common::{is_posixly_correct, write_stdout_checked};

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
        Self {
            desc: desc.into(),
            mime_type,
            charset: "binary",
        }
    }

    fn text(desc: impl Into<String>, mime_type: &'static str, charset: &'static str) -> Self {
        Self {
            desc: desc.into(),
            mime_type,
            charset,
        }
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
    let mut err = None;
    while out.len() < max_bytes {
        let want = (max_bytes - out.len()).min(chunk.len());
        match sys.read_fd(fd, &mut chunk[..want]) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&chunk[..n]),
            Err(e) => {
                err = Some(e);
                break;
            }
        }
    }
    match err {
        Some(e) => Err(e),
        _ => Ok(out),
    }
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
        | if follow_symlinks {
            0
        } else {
            rustbox_sys::primitives::DD_O_NOFOLLOW
        };
    let fd = sys.open_dd_input_flags(path, flags)?;
    if let Ok(st) = sys.fstat_fd(fd) {
        if (st.st_mode & 0o170000) != 0o100000 {
            let _ = sys.close_fd(fd);
            return Err(22);
        }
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
        let name_aligned = (namesz + 3) & !3;
        let desc_aligned = (descsz + 3) & !3;
        if pos.saturating_add(name_aligned).saturating_add(desc_aligned) > note_bytes.len() {
            break;
        }
        let name = &note_bytes[pos..pos + namesz];
        let desc = &note_bytes[pos + name_aligned..pos + name_aligned + descsz];
        pos += name_aligned + desc_aligned;
        if ntype == 3 && (name == b"GNU\0" || name == b"GNU") && !desc.is_empty() && desc.len() <= 64 {
            let kind = match desc.len() {
                20 => "sha1",
                16 => "md5/uuid",
                32 => "sha256",
                _ => "xxHash",
            };
            let mut hex = String::with_capacity(desc.len() * 2);
            const HEX: &[u8; 16] = b"0123456789abcdef";
            for &b in desc {
                hex.push(HEX[(b >> 4) as usize] as char);
                hex.push(HEX[(b & 0xf) as usize] as char);
            }
            return Some(format!("BuildID[{kind}]={hex}"));
        }
    }
    None
}

fn classify_elf(buf: &[u8]) -> Option<Classification> {
    let ident = parse_ident::<AnyEndian>(buf.get(..16)?).ok()?;
    let wide = ident.1 == Class::ELF64;
    let hdr = FileHeader::parse_tail(ident, buf.get(16..if wide { 64 } else { 52 })?).ok()?;
    let bits = if wide { "64-bit" } else { "32-bit" };
    let (end, endian) = match hdr.endianness {
        AnyEndian::Little => ("LSB", Endian::Little),
        AnyEndian::Big => ("MSB", Endian::Big),
    };
    // A bounded prefix can contain all program headers while the section
    // table at EOF is unavailable. Parse the two tables independently.
    let slice = |off: u64, len: u64| {
        buf.get(off as usize..off.saturating_add(len) as usize)
            .unwrap_or_default()
    };
    let table = |off: u64, size: u16, count: u16, want: u16| {
        if off > 0 && size == want {
            slice(off, size as u64 * count as u64)
        } else {
            &[]
        }
    };
    let phdrs = SegmentTable::new(
        hdr.endianness,
        hdr.class,
        table(
            hdr.e_phoff,
            hdr.e_phentsize,
            hdr.e_phnum,
            if wide { 56 } else { 32 },
        ),
    );
    let shdrs = SectionHeaderTable::new(
        hdr.endianness,
        hdr.class,
        table(
            hdr.e_shoff,
            hdr.e_shentsize,
            hdr.e_shnum,
            if wide { 64 } else { 40 },
        ),
    );
    let has_interp = phdrs.iter().any(|p| p.p_type == PT_INTERP);
    let dynamic = phdrs.iter().find(|p| p.p_type == PT_DYNAMIC);
    let mut pie = false;
    let mut needed = false;
    if let Some(p) = dynamic
        && let Some(bytes) = buf.get(p.p_offset as usize..p.p_offset.saturating_add(p.p_filesz) as usize)
    {
        let word = if wide { 8 } else { 4 };
        let read = |entry: &[u8], pos| {
            if word == 8 {
                get_u64(entry, pos, endian)
            } else {
                get_u32(entry, pos, endian).map(u64::from)
            }
        };
        for entry in bytes.chunks_exact(word * 2) {
            match read(entry, 0) {
                Some(0) => break,
                Some(1) => needed = true, // DT_NEEDED
                Some(0x6fff_fffb) => pie = read(entry, word).unwrap_or(0) & 0x0800_0000 != 0, // DF_1_PIE
                _ => (),
            }
        }
    }
    let has_entry_or_interp = pie || hdr.e_entry != 0 || has_interp;

    let (kind_str, mime) = match hdr.e_type {
        1 => ("relocatable", "application/x-object"),
        2 => ("executable", "application/x-executable"),
        3 if has_entry_or_interp => ("pie executable", "application/x-pie-executable"),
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
        } else if has_interp || dynamic.is_some() {
            desc.push_str(", dynamically linked");
            if let Some(ip) = phdrs.iter().find(|p| p.p_type == PT_INTERP) {
                let start = usize::try_from(ip.p_offset).ok();
                let len = usize::try_from(ip.p_filesz).ok();
                if let (Some(s), Some(l)) = (start, len) {
                    if let Some(raw) = buf.get(s..s.saturating_add(l)) {
                        let nul = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
                        let interp = String::from_utf8_lossy(&raw[..nul]);
                        if !interp.is_empty() {
                            desc.push_str(&format!(", interpreter {interp}"));
                        }
                    }
                }
            }
        } else {
            desc.push_str(", statically linked");
        }
    }

    let mut build_id = None;
    for ph in phdrs.iter().filter(|p| p.p_type == PT_NOTE) {
        if let (Ok(s), Ok(l)) = (usize::try_from(ph.p_offset), usize::try_from(ph.p_filesz)) {
            if let Some(slice) = buf.get(s..s.saturating_add(l).min(s.saturating_add(4096))) {
                if let Some(bid) = find_gnu_build_id(slice, endian) {
                    build_id = Some(bid);
                    break;
                }
            }
        }
    }
    if build_id.is_none() {
        for sh in shdrs.iter().filter(|s| s.sh_type == SHT_NOTE) {
            if let (Ok(s), Ok(l)) = (usize::try_from(sh.sh_offset), usize::try_from(sh.sh_size)) {
                if let Some(slice) = buf.get(s..s.saturating_add(l).min(s.saturating_add(4096))) {
                    if let Some(bid) = find_gnu_build_id(slice, endian) {
                        build_id = Some(bid);
                        break;
                    }
                }
            }
        }
    }
    if let Some(bid) = build_id {
        desc.push_str(", ");
        desc.push_str(&bid);
    }

    if !shdrs.is_empty() {
        let names = shdrs
            .get(hdr.e_shstrndx as usize)
            .ok()
            .map(|h| slice(h.sh_offset, h.sh_size))
            .unwrap_or_default();
        let has_debug = shdrs.iter().any(|s| {
            names
                .get(s.sh_name as usize..)
                .is_some_and(|n| n.starts_with(b".debug_") || n.starts_with(b".zdebug_"))
        });
        if has_debug {
            desc.push_str(", with debug_info");
        }
        let has_symtab = shdrs.iter().any(|s| s.sh_type == SHT_SYMTAB);
        if matches!(hdr.e_type, 2 | 3) {
            if has_symtab {
                desc.push_str(", not stripped");
            } else {
                desc.push_str(", stripped");
            }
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
    // Check legacy V7 tar header octal checksum at [148..156]
    if buf[0] == 0 {
        return None;
    }
    let chk_field = &buf[148..156];
    let mut trimmed = chk_field;
    while let Some((&first, rest)) = trimmed.split_first() {
        if first == b' ' || first == 0 {
            trimmed = rest;
        } else {
            break;
        }
    }
    let mut digits = 0usize;
    let mut stored = 0u32;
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
    let mut unsigned_sum = 0u32;
    let mut signed_sum = 0i32;
    for (idx, &b) in buf[..512].iter().enumerate() {
        let eb = if (148..156).contains(&idx) { b' ' } else { b };
        unsigned_sum += u32::from(eb);
        signed_sum += i32::from(eb as i8);
    }
    if stored == unsigned_sum || stored as i32 == signed_sum {
        Some("tar archive")
    } else {
        None
    }
}

fn try_gzip_peek(buf: &[u8], max_out: usize, budget: &mut ResourceBudget) -> Option<Vec<u8>> {
    if buf.len() < 10 || buf[0] != 0x1f || buf[1] != 0x8b || buf[2] != 0x08 {
        return None;
    }
    let flg = buf[3];
    let mut pos = 10usize;
    if flg & 0x04 != 0 {
        if pos + 2 > buf.len() {
            return None;
        }
        let xlen = u16::from_le_bytes([buf[pos], buf[pos + 1]]) as usize;
        pos = pos.saturating_add(2 + xlen);
    }
    if flg & 0x08 != 0 {
        let nul = buf.get(pos..)?.iter().position(|&b| b == 0)?;
        pos += nul + 1;
    }
    if flg & 0x10 != 0 {
        let nul = buf.get(pos..)?.iter().position(|&b| b == 0)?;
        pos += nul + 1;
    }
    if flg & 0x02 != 0 {
        pos = pos.saturating_add(2);
    }
    let stream = buf.get(pos..)?;
    let limit = max_out.min(65536);
    let mut dec = compcol::deflate::Decoder::new();
    let mut v = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut consumed = 0usize;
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
    budget
        .record_io_and_check_ratio(pos.saturating_add(consumed).max(1) as u64, v.len() as u64)
        .ok()?;
    Some(v)
}

fn try_bzip2_peek(src: &[u8], budget: &mut ResourceBudget) -> Option<Vec<u8>> {
    if src.is_empty() {
        return None;
    }
    let max_out = usize::try_from(budget.max_item_bytes).unwrap_or(usize::MAX);
    let mut dec = compcol::bzip2::Decoder::new();
    dec.set_output_limit(max_out as u64);
    let mut out = Vec::new();
    let mut chunk = [0u8; 8192];
    let mut consumed = 0usize;
    loop {
        let (p, status) = dec.decode(&src[consumed..], &mut chunk).ok()?;
        consumed += p.consumed;
        if out.len().saturating_add(p.written) > max_out {
            return None;
        }
        if p.consumed > 0 || p.written > 0 {
            budget
                .record_io_and_check_ratio(p.consumed as u64, p.written as u64)
                .ok()?;
        }
        out.extend_from_slice(&chunk[..p.written]);
        match status {
            Status::StreamEnd => {
                if consumed != src.len() {
                    return None;
                }
                return Some(out);
            }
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
            if consumed != src.len() {
                return None;
            }
            return Some(out);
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
    let mut pos = skip_ws(0);
    if buf.starts_with(b"\xef\xbb\xbf") {
        pos = skip_ws(3);
    }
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
    enum JState {
        Value,
        ObjKeyOrEnd,
        ObjKey,
        AfterValue,
    }

    let mut stack: Vec<bool> = Vec::new(); // true = object, false = array
    let mut state = JState::Value;

    loop {
        pos = skip_ws(pos);
        match state {
            JState::Value => match buf.get(pos).copied() {
                Some(b'{') => {
                    if stack.len() + 1 > max_nesting {
                        return false;
                    }
                    stack.push(true);
                    pos += 1;
                    state = JState::ObjKeyOrEnd;
                }
                Some(b'[') => {
                    if stack.len() + 1 > max_nesting {
                        return false;
                    }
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
                Some(b't') if buf.get(pos..pos + 4) == Some(b"true") => {
                    pos += 4;
                    state = JState::AfterValue;
                }
                Some(b'f') if buf.get(pos..pos + 5) == Some(b"false") => {
                    pos += 5;
                    state = JState::AfterValue;
                }
                Some(b'n') if buf.get(pos..pos + 4) == Some(b"null") => {
                    pos += 4;
                    state = JState::AfterValue;
                }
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
                let Some(after_key) = parse_str(pos) else {
                    return false;
                };
                pos = skip_ws(after_key);
                if buf.get(pos) != Some(&b':') {
                    return false;
                }
                pos += 1;
                state = JState::Value;
            }
            JState::AfterValue => match stack.last().copied() {
                None => break,
                Some(true) => match buf.get(pos).copied() {
                    Some(b',') => {
                        pos += 1;
                        state = JState::ObjKey;
                    }
                    Some(b'}') => {
                        pos += 1;
                        stack.pop();
                    }
                    _ => return false,
                },
                Some(false) => match buf.get(pos).copied() {
                    Some(b',') => {
                        pos += 1;
                        state = JState::Value;
                    }
                    Some(b']') => {
                        pos += 1;
                        stack.pop();
                    }
                    _ => return false,
                },
            },
        }
    }

    pos = skip_ws(pos);
    pos == buf.len() && stack.is_empty()
}

fn detect_text_encoding(buf: &[u8]) -> Option<(&'static str, &'static str)> {
    let mut non_ascii = false;
    for &b in buf {
        if b == 0 || (b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r' | 0x07 | 0x08 | 0x0b | 0x0c | 0x1b)) {
            return None;
        }
        if b >= 0x80 {
            non_ascii = true;
        }
    }
    if !non_ascii {
        return Some(("ASCII text", "us-ascii"));
    }
    if core::str::from_utf8(buf).is_ok() {
        return Some(("Unicode text, UTF-8 text", "utf-8"));
    }
    // Check ISO-8859-1 printable range (0xA0..=0xFF)
    if buf.iter().all(|&b| b < 0x80 || b >= 0xa0) {
        return Some(("ISO-8859 text", "iso-8859-1"));
    }
    None
}

fn classify_shebang(first_line: &[u8], enc_label: &str, charset: &'static str) -> Option<Classification> {
    let rest = first_line.strip_prefix(b"#!")?;
    let trimmed = String::from_utf8_lossy(rest);
    let mut parts = trimmed.split_whitespace();
    let interp_path = parts.next()?;
    let base = interp_path.rsplit('/').next().unwrap_or(interp_path);
    let tool = if base == "env" {
        parts.find(|p| !p.starts_with('-')).unwrap_or("env")
    } else {
        base
    };
    let (label, mime) = if tool == "sh" || tool == "dash" || tool == "ash" {
        ("POSIX shell script", "text/x-shellscript")
    } else if tool == "bash" {
        ("Bourne-Again shell script", "text/x-shellscript")
    } else if tool.starts_with("python") {
        ("Python script", "text/x-script.python")
    } else if tool.starts_with("perl") {
        ("Perl script", "text/x-perl")
    } else if tool.ends_with("awk") {
        ("awk script", "text/x-awk")
    } else if tool == "sed" {
        ("sed script", "text/x-sed")
    } else {
        return Some(Classification::text(
            format!("a {interp_path} script, {enc_label} executable"),
            "text/plain",
            charset,
        ));
    };
    Some(Classification::text(
        format!("{label}, {enc_label} executable"),
        mime,
        charset,
    ))
}

fn classify_buffer(buf: &[u8], excl: u32, uncompress: bool, budget: &mut ResourceBudget) -> Classification {
    if buf.is_empty() {
        return Classification::binary("empty", "inode/x-empty");
    }

    // 1.ELF
    if (excl & EXCL_ELF) == 0 && buf.starts_with(b"\x7fELF") {
        if let Some(c) = classify_elf(buf) {
            return c;
        }
    }

    // 2. Static library archives & bytecode/executables
    if buf.starts_with(b"!<arch>\n") {
        return Classification::binary("current ar archive", "application/x-archive");
    }
    if buf.starts_with(b"!<thin>\n") {
        return Classification::binary("thin ar archive", "application/x-archive");
    }
    if buf.len() >= 0x206 && &buf[0x202..0x206] == b"HdrS" {
        return Classification::binary(
            "Linux kernel x86 boot executable bzImage",
            "application/x-linux-kernel",
        );
    }
    if buf.len() >= 0x3c && &buf[0x38..0x3c] == b"ARM\x64" {
        return Classification::binary(
            "Linux kernel ARM64 boot executable Image, little-endian",
            "application/x-linux-kernel",
        );
    }
    if buf.len() >= 0x38 && &buf[0x30..0x36] == b"RISCV\0" {
        return Classification::binary(
            "Linux kernel RISC-V boot executable Image",
            "application/x-linux-kernel",
        );
    }
    if buf.starts_with(b"\x27\x05\x19\x56") {
        return Classification::binary("u-boot legacy uImage", "application/octet-stream");
    }
    if buf.starts_with(b"\xd0\x0d\xfe\xed") {
        return Classification::binary("Device Tree Blob", "application/x-dtb");
    }
    if buf.starts_with(b"\0asm") {
        return Classification::binary("WebAssembly (wasm) binary module", "application/wasm");
    }
    if buf.starts_with(b"BC\xc0\xde") {
        return Classification::binary("LLVM IR bitcode", "application/x-llvm");
    }
    if buf.starts_with(b"\xca\xfe\xba\xbe") {
        return Classification::binary("compiled Java class data", "application/x-java-applet");
    }
    if matches!(
        buf.get(0..4),
        Some(b"\xfe\xed\xfa\xcf" | b"\xcf\xfa\xed\xfe" | b"\xfe\xed\xfa\xce" | b"\xce\xfa\xed\xfe")
    ) {
        let bits = if matches!(buf.get(0..4), Some(b"\xfe\xed\xfa\xcf" | b"\xcf\xfa\xed\xfe")) {
            "64-bit"
        } else {
            "32-bit"
        };
        return Classification::binary(format!("Mach-O {bits} executable"), "application/x-mach-binary");
    }
    if buf.starts_with(b"MZ") {
        if let Some(pe_off) = get_u32(buf, 0x3c, Endian::Little).map(|v| v as usize) {
            if buf.get(pe_off..pe_off.saturating_add(4)) == Some(b"PE\0\0") {
                if let Some(magic) = get_u16(buf, pe_off + 24, Endian::Little) {
                    let label = if magic == 0x20b {
                        "PE32+ executable (x86-64), for MS Windows"
                    } else {
                        "PE32 executable, for MS Windows"
                    };
                    return Classification::binary(label, "application/vnd.microsoft.portable-executable");
                }
            }
        }
        return Classification::binary("MS-DOS executable", "application/x-dosexec");
    }

    // 3. Compressed streams (with optional `-z` inner peek bounded by `budget`)
    if (excl & EXCL_COMPRESS) == 0 {
        if buf.starts_with(b"\x1f\x8b\x08") {
            if uncompress {
                let cap = (budget.max_item_bytes.min(65536)) as usize;
                if let Some(inner) = try_gzip_peek(buf, cap, budget) {
                    let sub = classify_buffer(&inner, excl | EXCL_COMPRESS, false, budget);
                    return Classification::binary(
                        format!("{} (gzip compressed data)", sub.desc),
                        sub.mime_type,
                    );
                }
            }
            return Classification::binary("gzip compressed data", "application/gzip");
        }
        if buf.starts_with(b"\xfd7zXZ\x00") {
            return Classification::binary("XZ compressed data", "application/x-xz");
        }
        if buf.starts_with(b"\x28\xb5\x2f\xfd") {
            return Classification::binary("Zstandard compressed data (v0.8+)", "application/zstd");
        }
        if buf.len() >= 4 && &buf[0..3] == b"BZh" && (b'1'..=b'9').contains(&buf[3]) {
            if uncompress {
                if let Some(inner) = try_bzip2_peek(buf, budget) {
                    let sub = classify_buffer(&inner, excl | EXCL_COMPRESS, false, budget);
                    return Classification::binary(
                        format!("{} (bzip2 compressed data)", sub.desc),
                        sub.mime_type,
                    );
                }
            }
            return Classification::binary("bzip2 compressed data", "application/x-bzip2");
        }
        if buf.starts_with(b"\x04\x22\x4d\x18") {
            return Classification::binary("LZ4 compressed data (v1.4+)", "application/x-lz4");
        }
        if buf.starts_with(b"\x1f\x9d") {
            return Classification::binary("compress'd data", "application/x-compress");
        }
    }

    // 4. Archives (`tar`, `cpio`, `zip`, `7z`)
    if (excl & EXCL_TAR) == 0 {
        if let Some(tar_desc) = is_valid_tar_header(buf) {
            return Classification::binary(tar_desc, "application/x-tar");
        }
    }
    if buf.starts_with(b"070701") {
        return Classification::binary("ASCII cpio archive (SVR4 with no CRC)", "application/x-cpio");
    }
    if buf.starts_with(b"070702") {
        return Classification::binary("ASCII cpio archive (SVR4 with CRC)", "application/x-cpio");
    }
    if buf.starts_with(b"070707") {
        return Classification::binary("ASCII cpio archive (pre-SVR4 or odc)", "application/x-cpio");
    }
    if buf.starts_with(b"\xc7\x71") || buf.starts_with(b"\x71\xc7") {
        return Classification::binary("cpio archive", "application/x-cpio");
    }
    if buf.starts_with(b"PK\x03\x04") || buf.starts_with(b"PK\x05\x06") {
        return Classification::binary("Zip archive data", "application/zip");
    }
    if buf.starts_with(b"7z\xbc\xaf\x27\x1c") {
        return Classification::binary("7-zip archive data", "application/x-7z-compressed");
    }

    // 5. Filesystems & disk superblocks
    if buf.starts_with(b"hsqs") {
        return Classification::binary("Squashfs filesystem, little endian", "application/x-squashfs");
    }
    if buf.starts_with(b"sqsh") {
        return Classification::binary("Squashfs filesystem, big endian", "application/x-squashfs");
    }
    if buf.len() > 1024 {
        let empty_f = (false, Vec::new());
        let sbs = probe_all_superblocks(
            buf.len() as u64,
            &[],
            0,
            true,
            &empty_f,
            &empty_f,
            |_, _| false,
            |off, dst| {
                let Ok(start) = usize::try_from(off) else {
                    return 0;
                };
                if start >= buf.len() {
                    return 0;
                }
                let avail = (buf.len() - start).min(dst.len());
                dst[..avail].copy_from_slice(&buf[start..start + avail]);
                avail
            },
        );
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
    if buf.len() >= 512 && &buf[510..512] == b"\x55\xaa" {
        return Classification::binary("DOS/MBR boot sector", "application/octet-stream");
    }

    // 6. Media & databases
    if buf.starts_with(b"%PDF-") {
        return Classification::binary("PDF document", "application/pdf");
    }
    if buf.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Classification::binary("PNG image data", "image/png");
    }
    if buf.starts_with(b"\xff\xd8\xff") {
        return Classification::binary("JPEG image data", "image/jpeg");
    }
    if buf.starts_with(b"GIF87a") || buf.starts_with(b"GIF89a") {
        return Classification::binary("GIF image data", "image/gif");
    }
    if buf.len() >= 12 && &buf[0..4] == b"RIFF" && &buf[8..12] == b"WEBP" {
        return Classification::binary("RIFF (little-endian) data, Web/P image", "image/webp");
    }
    if buf.len() >= 12 && &buf[0..4] == b"RIFF" && &buf[8..12] == b"WAVE" {
        return Classification::binary("RIFF (little-endian) data, WAVE audio", "audio/x-wav");
    }
    if buf.starts_with(b"OggS") {
        return Classification::binary("Ogg data", "application/ogg");
    }
    if buf.starts_with(b"fLaC") {
        return Classification::binary("FLAC audio bitstream data", "audio/flac");
    }
    if buf.starts_with(b"SQLite format 3\0") {
        return Classification::binary("SQLite 3.x database", "application/vnd.sqlite3");
    }

    // 7. Text, scripts, diffs, XML/HTML, PEM, and bounded JSON
    if (excl & EXCL_ENCODING) == 0 {
        if let Some((enc_label, charset)) = detect_text_encoding(buf) {
            if (excl & EXCL_TEXT) == 0 {
                let first_line_end = buf.iter().position(|&b| b == b'\n').unwrap_or(buf.len());
                let first_line = &buf[..first_line_end];
                if let Some(sh) = classify_shebang(first_line, enc_label, charset) {
                    return sh;
                }
                if buf.starts_with(b"-----BEGIN CERTIFICATE-----") {
                    return Classification::text("PEM certificate", "application/x-pem-file", charset);
                }
                if buf.starts_with(b"-----BEGIN OPENSSH PRIVATE KEY-----") {
                    return Classification::text("OpenSSH private key", "text/plain", charset);
                }
                if buf.starts_with(b"diff --git ")
                    || (buf.starts_with(b"--- ") && buf.windows(5).any(|w| w == b"\n+++ "))
                {
                    return Classification::text(
                        format!("unified diff output, {enc_label}"),
                        "text/x-diff",
                        charset,
                    );
                }
                let trimmed = buf
                    .iter()
                    .position(|b| !b.is_ascii_whitespace())
                    .map(|p| &buf[p..])
                    .unwrap_or(b"");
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
    }

    Classification::binary("data", "application/octet-stream")
}

fn classify_symlink_path(sys: &mut Sys, path: &[u8]) -> Classification {
    let target = sys
        .readlink(path)
        .map(|t| String::from_utf8_lossy(&t).into_owned())
        .unwrap_or_default();
    let broken = sys.stat(path, true).is_err();
    let desc = if broken {
        format!("broken symbolic link to {target}")
    } else {
        format!("symbolic link to {target}")
    };
    Classification::binary(desc, "inode/symlink")
}

fn classify_target(
    sys: &mut Sys,
    input: Result<i32, i32>,
    path: &[u8],
    follow_symlinks: bool,
    special_files: bool,
    error_exit: bool,
    eff_max: usize,
    excl: u32,
    uncompress: bool,
    budget: &mut ResourceBudget,
) -> Result<Classification, i32> {
    if path == b"-" {
        return match read_fd_bounded(sys, 0, eff_max) {
            Ok(buf) => Ok(classify_buffer(&buf, excl, uncompress, budget)),
            Err(e) if error_exit => Err(e),
            Err(_) => Ok(Classification::binary("cannot open", "inode/x-empty")),
        };
    }

    let fd = match input {
        Ok(f) => f,
        Err(40) if !follow_symlinks => return Ok(classify_symlink_path(sys, path)),
        Err(errno) => {
            if !follow_symlinks && sys.lstat_kind(path) == Ok(FileKind::Symlink) {
                return Ok(classify_symlink_path(sys, path));
            }
            if follow_symlinks
                && sys.lstat_kind(path) == Ok(FileKind::Symlink)
                && sys.stat(path, true).is_err()
            {
                let target = sys
                    .readlink(path)
                    .map(|t| String::from_utf8_lossy(&t).into_owned())
                    .unwrap_or_default();
                return Ok(Classification::binary(
                    format!("broken symbolic link to {target}"),
                    "inode/symlink",
                ));
            }
            if sys.lstat_kind(path) == Ok(FileKind::Dir) {
                return Ok(Classification::binary("directory", "inode/directory"));
            }
            if let Ok(st) = sys.stat(path, follow_symlinks) {
                match st.st_mode & 0o170000 {
                    0o040000 => return Ok(Classification::binary("directory", "inode/directory")),
                    0o010000 => return Ok(Classification::binary("fifo (named pipe)", "inode/fifo")),
                    0o140000 => return Ok(Classification::binary("socket", "inode/socket")),
                    0o060000 if !special_files => {
                        return Ok(Classification::binary("block special", "inode/blockdevice"));
                    }
                    0o020000 if !special_files => {
                        return Ok(Classification::binary("character special", "inode/chardevice"));
                    }
                    _ => {}
                }
            }
            if error_exit {
                return Err(errno);
            }
            let mut desc = Vec::from(&b"cannot open ("[..]);
            rustbox_core::diag::append_strerror(&mut desc, errno);
            desc.push(b')');
            return Ok(Classification::binary(
                String::from_utf8_lossy(&desc).into_owned(),
                "inode/x-empty",
            ));
        }
    };

    if let Ok(st) = sys.fstat_fd(fd) {
        match st.st_mode & 0o170000 {
            0o040000 => {
                let _ = sys.close_fd(fd);
                return Ok(Classification::binary("directory", "inode/directory"));
            }
            0o010000 => {
                let _ = sys.close_fd(fd);
                return Ok(Classification::binary("fifo (named pipe)", "inode/fifo"));
            }
            0o140000 => {
                let _ = sys.close_fd(fd);
                return Ok(Classification::binary("socket", "inode/socket"));
            }
            0o060000 if !special_files => {
                let _ = sys.close_fd(fd);
                return Ok(Classification::binary("block special", "inode/blockdevice"));
            }
            0o020000 if !special_files => {
                let _ = sys.close_fd(fd);
                return Ok(Classification::binary("character special", "inode/chardevice"));
            }
            _ => {}
        }
    }

    let read_res = read_fd_bounded(sys, fd, eff_max);
    let _ = sys.close_fd(fd);
    match read_res {
        Ok(buf) => Ok(classify_buffer(&buf, excl, uncompress, budget)),
        Err(e) if error_exit => Err(e),
        Err(_) => Ok(Classification::binary("cannot open", "inode/x-empty")),
    }
}

pub fn run_file(program_name: &[u8], args: &[&[u8]], sys: &mut Sys) -> i32 {
    let prog = short_program_name(program_name);
    let mut follow_symlinks = is_posixly_correct(sys);
    let mut brief = false;
    let mut mime_mode = MimeMode::Human;
    let mut special_files = false;
    let mut uncompress = false;
    let mut nopad = false;
    let mut nulsep = false;
    let mut error_exit = false;
    let mut excl = 0u32;
    let mut bytes_max: Option<usize> = None;
    let mut separator: Vec<u8> = b":".to_vec();
    let mut files_from: Vec<Vec<u8>> = Vec::new();
    let mut targets: Vec<Vec<u8>> = Vec::new();
    let mut stop_opts = false;

    let mut i = 0usize;
    while i < args.len() {
        let a = args[i];
        if !stop_opts && a == b"--" {
            stop_opts = true;
            i += 1;
            continue;
        }
        if !stop_opts && a.starts_with(b"--") && a.len() > 2 {
            let (opt, inline) = match a.iter().position(|&b| b == b'=') {
                Some(eq) => (&a[..eq], Some(&a[eq + 1..])),
                None => (a, None),
            };
            let take_val = |inline: Option<&[u8]>, i: &mut usize| -> Option<Vec<u8>> {
                if let Some(v) = inline {
                    Some(v.to_vec())
                } else if *i + 1 < args.len() {
                    *i += 1;
                    Some(args[*i].to_vec())
                } else {
                    None
                }
            };
            match opt {
                b"--help" => {
                    let msg = b"Usage: file [-bEhiLNsvz0] [-e test] [-f namefile] [-F sep] [--mime] [--mime-type] [--mime-encoding] file...\n";
                    return match write_stdout_checked(sys, prog, msg, 1) {
                        Ok(()) => 0,
                        Err(rc) => rc,
                    };
                }
                b"--version" => {
                    return match write_stdout_checked(sys, prog, b"file (Rustbox) 0.1.0\n", 1) {
                        Ok(()) => 0,
                        Err(rc) => rc,
                    };
                }
                b"--brief" => brief = true,
                b"--mime" => mime_mode = MimeMode::MimeFull,
                b"--mime-type" => mime_mode = MimeMode::MimeType,
                b"--mime-encoding" => mime_mode = MimeMode::MimeEncoding,
                b"--dereference" => follow_symlinks = true,
                b"--no-dereference" => follow_symlinks = false,
                b"--special-files" => special_files = true,
                b"--uncompress" => uncompress = true,
                b"--no-pad" => nopad = true,
                b"--print0" => nulsep = true,
                b"--separator" => {
                    let Some(v) = take_val(inline, &mut i) else {
                        return 1;
                    };
                    separator = v;
                }
                b"--files-from" => {
                    let Some(v) = take_val(inline, &mut i) else {
                        return 1;
                    };
                    files_from.push(v);
                }
                b"--exclude" | b"--exclude-quiet" => {
                    let Some(v) = take_val(inline, &mut i) else {
                        return 1;
                    };
                    if let Some(bit) = exclude_bit(&v) {
                        excl |= bit;
                    } else if opt == b"--exclude" {
                        let _ = sys.write_fd(2, b"file: Invalid exclude option\n");
                        return 1;
                    }
                }
                b"--parameter" => {
                    let Some(v) = take_val(inline, &mut i) else {
                        return 1;
                    };
                    let Some(n) = v.strip_prefix(b"bytes=").and_then(parse_dec_usize) else {
                        return 1;
                    };
                    bytes_max = Some(n);
                }
                _ => {
                    let msg = format!(
                        "{}: unrecognized option '{}'\n",
                        String::from_utf8_lossy(prog),
                        String::from_utf8_lossy(opt)
                    );
                    let _ = sys.write_fd(2, msg.as_bytes());
                    return 1;
                }
            }
            i += 1;
            continue;
        }
        if !stop_opts && a.starts_with(b"-") && a.len() > 1 {
            let mut k = 1usize;
            while k < a.len() {
                match a[k] {
                    b'v' => {
                        return match write_stdout_checked(sys, prog, b"file (Rustbox) 0.1.0\n", 1) {
                            Ok(()) => 0,
                            Err(rc) => rc,
                        };
                    }
                    b'b' => brief = true,
                    b'i' => mime_mode = MimeMode::MimeFull,
                    b'L' => follow_symlinks = true,
                    b'h' => follow_symlinks = false,
                    b's' => special_files = true,
                    b'z' => uncompress = true,
                    b'N' => nopad = true,
                    b'0' => nulsep = true,
                    b'E' => error_exit = true,
                    b'F' | b'f' | b'e' | b'P' => {
                        let ch = a[k];
                        let val = if k + 1 < a.len() {
                            a[k + 1..].to_vec()
                        } else if i + 1 < args.len() {
                            i += 1;
                            args[i].to_vec()
                        } else {
                            return 1;
                        };
                        match ch {
                            b'F' => separator = val,
                            b'f' => files_from.push(val),
                            b'e' => {
                                let Some(bit) = exclude_bit(&val) else {
                                    let _ = sys.write_fd(2, b"file: Invalid exclude option\n");
                                    return 1;
                                };
                                excl |= bit;
                            }
                            b'P' => {
                                let Some(n) = val.strip_prefix(b"bytes=").and_then(parse_dec_usize) else {
                                    return 1;
                                };
                                bytes_max = Some(n);
                            }
                            _ => {}
                        }
                        break;
                    }
                    other => {
                        let msg = format!(
                            "{}: invalid option -- '{}'\n",
                            String::from_utf8_lossy(prog),
                            other as char
                        );
                        let _ = sys.write_fd(2, msg.as_bytes());
                        return 1;
                    }
                }
                k += 1;
            }
            i += 1;
            continue;
        }
        targets.push(a.to_vec());
        i += 1;
    }

    let mut file_budget = ResourceBudget::archive_default();
    let default_limit = if uncompress { DEFAULT_READ_LIMIT } else { 128 * 1024 };
    let eff_max = bytes_max
        .unwrap_or(default_limit)
        .min(file_budget.max_item_bytes.min(usize::MAX as u64) as usize);
    let max_out_bytes = (file_budget.max_item_bytes.min(64 * 1024 * 1024)) as usize;
    if separator.len() > eff_max {
        let _ = sys.write_fd(2, b"file: separator exceeds resource budget\n");
        return 1;
    }

    for lf in &files_from {
        let Ok(list_bytes) = read_list_file_bounded(sys, lf, eff_max, follow_symlinks) else {
            let msg = format!(
                "{}: cannot open '{}'\n",
                String::from_utf8_lossy(prog),
                String::from_utf8_lossy(lf)
            );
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
        | if follow_symlinks {
            0
        } else {
            rustbox_sys::primitives::DD_O_NOFOLLOW
        };
    // Finish opening named operands before inspecting any file contents.
    let inputs: Vec<_> = targets.iter().map(|path| {
        if path == b"-" { Ok(0) } else { sys.open_dd_input_flags(path, flags) }
    }).collect();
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
        let cls = match classify_target(
            sys,
            input,
            target,
            follow_symlinks,
            special_files,
            error_exit,
            eff_max,
            excl,
            uncompress,
            &mut file_budget,
        ) {
            Ok(c) => c,
            Err(_) => {
                let msg = format!(
                    "{}: cannot open '{}'\n",
                    String::from_utf8_lossy(prog),
                    String::from_utf8_lossy(target)
                );
                let _ = sys.write_fd(2, msg.as_bytes());
                exit_code = 1;
                continue;
            }
        };

        if !brief {
            let disp: &[u8] = if target == b"-" { b"/dev/stdin" } else { target };
            let pad = if nopad || width < disp.len() {
                0
            } else {
                width - disp.len()
            };
            let add_len = disp
                .len()
                .saturating_add(usize::from(nulsep))
                .saturating_add(separator.len())
                .saturating_add(pad)
                .saturating_add(2);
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
