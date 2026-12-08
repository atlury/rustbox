// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::base64::{self, Base64Decoder};
use rustbox_core::diag::format_error;
use rustbox_core::locale::LocaleKind;
use rustbox_sys::Sys;

use crate::common::{
    current_locale, emit_stderr, finish_stdout, locale_decimal_point, read_all_stdin,
    read_input_or_stdin, read_yesno, write_stdout_checked,
};
use crate::gzip_cmd::gzip_decompress_bytes;

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

fn emit_diag(sys: &mut dyn Sys, program_name: &[u8], errno: Option<i32>, msg: &[u8]) {
    let formatted = format_error(program_name, errno, msg);
    emit_stderr(sys, &formatted);
}

fn parse_u64_ascii(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() {
        return None;
    }
    let mut acc = 0u64;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add(u64::from(b - b'0'))?;
    }
    Some(acc)
}

fn parse_octal_u32(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() {
        return None;
    }
    let mut acc = 0u32;
    for &b in bytes {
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
    let fd = sys.open_create_mode(path, mode & 0o777, true, excl)?;
    let mut offset = 0usize;
    while offset < data.len() {
        let end = (offset + 65536).min(data.len());
        if let Err(e) = sys.write_fd(fd, &data[offset..end]) {
            let _ = sys.close_fd(fd);
            return Err(e);
        }
        offset = end;
    }
    let _ = sys.close_fd(fd);
    Ok(())
}

fn basename_bytes(path: &[u8]) -> &[u8] {
    path.rsplit(|&b| b == b'/').next().unwrap_or(path)
}

fn take_opt_arg<'a>(
    args: &[&'a [u8]],
    idx: &mut usize,
    arg: &'a [u8],
    j: usize,
    opt: u8,
    program_name: &[u8],
    sys: &mut dyn Sys,
) -> Option<&'a [u8]> {
    if j + 1 < arg.len() {
        Some(&arg[j + 1..])
    } else {
        *idx += 1;
        if *idx >= args.len() {
            let msg = format!("option requires an argument -- '{}'", opt as char);
            emit_diag(sys, program_name, None, msg.as_bytes());
            None
        } else {
            Some(args[*idx])
        }
    }
}

// ---------------------------------------------------------------------------
// 1. asa — interpret FORTRAN carriage-control characters
// ---------------------------------------------------------------------------

fn process_asa_stream(data: &[u8], out: &mut Vec<u8>) {
    let mut pos = 0usize;
    let mut pending_nl = false;

    while pos < data.len() {
        let end = data[pos..]
            .iter()
            .position(|&b| b == b'\n')
            .map(|rel| pos + rel)
            .unwrap_or(data.len());
        let line = &data[pos..end];
        pos = if end < data.len() { end + 1 } else { data.len() };

        if line.is_empty() {
            if pending_nl {
                out.push(b'\n');
            }
            pending_nl = true;
            continue;
        }

        let ctrl = line[0];
        let rest = &line[1..];
        match ctrl {
            b'+' => {
                if pending_nl {
                    out.push(b'\r');
                }
                out.extend_from_slice(rest);
                pending_nl = true;
            }
            b'0' => {
                if pending_nl {
                    out.push(b'\n');
                }
                out.push(b'\n');
                out.extend_from_slice(rest);
                pending_nl = true;
            }
            b'1' => {
                if pending_nl {
                    out.push(b'\n');
                }
                out.push(0x0c);
                out.extend_from_slice(rest);
                pending_nl = true;
            }
            _ => {
                if pending_nl {
                    out.push(b'\n');
                }
                out.extend_from_slice(rest);
                pending_nl = true;
            }
        }
    }

    if pending_nl {
        out.push(b'\n');
    }
}

pub fn run_asa(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let files: &[&[u8]] = if args.first() == Some(&b"--".as_slice()) {
        &args[1..]
    } else {
        args
    };

    let mut exit_code = 0i32;
    let mut out = Vec::new();

    if files.is_empty() {
        match read_all_stdin(sys) {
            Ok(data) => process_asa_stream(&data, &mut out),
            Err(e) => {
                emit_diag(sys, program_name, Some(e), b"stdin");
                return 1;
            }
        }
    } else {
        for &path in files {
            match read_input_or_stdin(path, sys) {
                Ok(data) => process_asa_stream(&data, &mut out),
                Err(e) => {
                    emit_diag(sys, program_name, Some(e), path);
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
    finish_stdout(sys, program_name, exit_code, 1)
}

// ---------------------------------------------------------------------------
// 2. uuencode — encode a binary file
// ---------------------------------------------------------------------------

#[inline]
fn encode_uu_char(v: u8) -> u8 {
    let masked = v & 0x3f;
    if masked == 0 {
        b'`'
    } else {
        masked + 0x20
    }
}

pub fn run_uuencode(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut use_base64 = false;
    let mut idx = 0usize;

    while idx < args.len() {
        let arg = args[idx];
        if arg == b"--" {
            idx += 1;
            break;
        }
        if !arg.starts_with(b"-") || arg == b"-" {
            break;
        }
        for &ch in &arg[1..] {
            if ch == b'm' {
                use_base64 = true;
            } else {
                let msg = format!("invalid option -- '{}'", ch as char);
                emit_diag(sys, program_name, None, msg.as_bytes());
                return 1;
            }
        }
        idx += 1;
    }

    let operands = &args[idx..];
    let (src_file, decode_pathname): (Option<&[u8]>, &[u8]) = match operands.len() {
        1 => (None, operands[0]),
        2 => (Some(operands[0]), operands[1]),
        0 => {
            emit_diag(sys, program_name, None, b"missing operand");
            return 1;
        }
        _ => {
            emit_diag(sys, program_name, None, b"extra operand");
            return 1;
        }
    };

    let (data, mode) = match src_file {
        None | Some(b"-") => match read_all_stdin(sys) {
            Ok(buf) => (buf, 0o644u32),
            Err(e) => {
                emit_diag(sys, program_name, Some(e), b"stdin");
                return 1;
            }
        },
        Some(path) => {
            let st_mode = match sys.stat(path, true) {
                Ok(st) => st.mode & 0o777,
                Err(e) => {
                    emit_diag(sys, program_name, Some(e), path);
                    return 1;
                }
            };
            match sys.read_file(path) {
                Ok(buf) => (buf, st_mode),
                Err(e) => {
                    emit_diag(sys, program_name, Some(e), path);
                    return 1;
                }
            }
        }
    };

    let mut out = Vec::with_capacity(data.len() * 2 + 64);
    if use_base64 {
        out.extend_from_slice(format!("begin-base64 {:o} ", mode).as_bytes());
        out.extend_from_slice(decode_pathname);
        out.push(b'\n');
        if !data.is_empty() {
            let encoded = base64::encode_raw(&data);
            let mut col = 0usize;
            base64::wrap_encoded(&encoded, 76, &mut col, &mut out);
            if col > 0 {
                out.push(b'\n');
            }
        }
        out.extend_from_slice(b"====\n");
    } else {
        out.extend_from_slice(format!("begin {:o} ", mode).as_bytes());
        out.extend_from_slice(decode_pathname);
        out.push(b'\n');

        let mut offset = 0usize;
        while offset < data.len() {
            let chunk_len = (data.len() - offset).min(45);
            let chunk = &data[offset..offset + chunk_len];
            out.push(encode_uu_char(chunk_len as u8));
            let mut i = 0usize;
            while i < chunk.len() {
                let b0 = chunk[i];
                let b1 = if i + 1 < chunk.len() { chunk[i + 1] } else { 0 };
                let b2 = if i + 2 < chunk.len() { chunk[i + 2] } else { 0 };
                out.push(encode_uu_char(b0 >> 2));
                out.push(encode_uu_char(((b0 & 0x03) << 4) | (b1 >> 4)));
                out.push(encode_uu_char(((b1 & 0x0f) << 2) | (b2 >> 6)));
                out.push(encode_uu_char(b2 & 0x3f));
                i += 3;
            }
            out.push(b'\n');
            offset += chunk_len;
        }
        out.extend_from_slice(b"`\nend\n");
    }

    if let Err(rc) = write_stdout_checked(sys, program_name, &out, 1) {
        return rc;
    }
    0
}

// ---------------------------------------------------------------------------
// 3. uudecode — decode a binary file
// ---------------------------------------------------------------------------

#[inline]
fn decode_uu_char(b: u8) -> Option<u8> {
    if b == b'`' {
        Some(0)
    } else if (0x20..=0x60).contains(&b) {
        Some((b - 0x20) & 0x3f)
    } else {
        None
    }
}

fn parse_begin_header(line: &[u8]) -> Option<(bool, u32, &[u8])> {
    let (is_b64, rest) = if let Some(r) = line.strip_prefix(b"begin-base64 ") {
        (true, r)
    } else if let Some(r) = line.strip_prefix(b"begin ") {
        (false, r)
    } else {
        return None;
    };

    let mut i = 0usize;
    while i < rest.len() && (rest[i] == b' ' || rest[i] == b'\t') {
        i += 1;
    }
    let mode_start = i;
    while i < rest.len() && rest[i] != b' ' && rest[i] != b'\t' {
        i += 1;
    }
    let mode = parse_octal_u32(&rest[mode_start..i])?;
    while i < rest.len() && (rest[i] == b' ' || rest[i] == b'\t') {
        i += 1;
    }
    if i >= rest.len() {
        return None;
    }
    Some((is_b64, mode & 0o7777, &rest[i..]))
}

fn decode_uudecode_input(
    program_name: &[u8],
    input: &[u8],
    override_out: Option<&[u8]>,
    sys: &mut dyn Sys,
) -> Result<(), i32> {
    let mut lines = Vec::new();
    let mut pos = 0usize;
    while pos < input.len() {
        let end = input[pos..]
            .iter()
            .position(|&b| b == b'\n')
            .map(|r| pos + r)
            .unwrap_or(input.len());
        let mut line = &input[pos..end];
        if line.ends_with(b"\r") {
            line = &line[..line.len() - 1];
        }
        lines.push(line);
        pos = if end < input.len() { end + 1 } else { input.len() };
    }

    let mut line_idx = 0usize;
    let mut header: Option<(bool, u32, &[u8])> = None;
    while line_idx < lines.len() {
        if let Some(h) = parse_begin_header(lines[line_idx]) {
            header = Some(h);
            line_idx += 1;
            break;
        }
        line_idx += 1;
    }

    let Some((is_b64, mode, header_path)) = header else {
        emit_diag(sys, program_name, None, b"no begin line");
        return Err(1);
    };

    let mut decoded = Vec::new();
    let mut found_end = false;

    if is_b64 {
        let mut dec = Base64Decoder::new();
        while line_idx < lines.len() {
            let line = lines[line_idx];
            line_idx += 1;
            if line == b"====" {
                found_end = true;
                break;
            }
            if !dec.feed(line, true, &mut decoded) {
                emit_diag(sys, program_name, None, b"invalid base64 data");
                return Err(1);
            }
        }
        if !found_end {
            emit_diag(sys, program_name, None, b"short file");
            return Err(1);
        }
        if !dec.finalize(&mut decoded) {
            emit_diag(sys, program_name, None, b"invalid base64 data");
            return Err(1);
        }
    } else {
        let mut saw_zero = false;
        while line_idx < lines.len() {
            let line = lines[line_idx];
            line_idx += 1;
            if line == b"end" {
                found_end = true;
                break;
            }
            if saw_zero {
                emit_diag(sys, program_name, None, b"no end line");
                return Err(1);
            }
            if line.is_empty() {
                saw_zero = true;
                continue;
            }
            let Some(n) = decode_uu_char(line[0]) else {
                emit_diag(sys, program_name, None, b"invalid uuencode data");
                return Err(1);
            };
            let count = n as usize;
            if count == 0 {
                saw_zero = true;
                continue;
            }
            let needed_chars = ((count + 2) / 3) * 4;
            if line.len() < 1 + needed_chars {
                emit_diag(sys, program_name, None, b"short line");
                return Err(1);
            }
            let payload = &line[1..1 + needed_chars];
            let mut emitted = 0usize;
            let mut j = 0usize;
            while j < payload.len() {
                let (Some(v0), Some(v1), Some(v2), Some(v3)) = (
                    decode_uu_char(payload[j]),
                    decode_uu_char(payload[j + 1]),
                    decode_uu_char(payload[j + 2]),
                    decode_uu_char(payload[j + 3]),
                ) else {
                    emit_diag(sys, program_name, None, b"invalid uuencode data");
                    return Err(1);
                };
                let b0 = (v0 << 2) | (v1 >> 4);
                let b1 = (v1 << 4) | (v2 >> 2);
                let b2 = (v2 << 6) | v3;
                if emitted < count {
                    decoded.push(b0);
                    emitted += 1;
                }
                if emitted < count {
                    decoded.push(b1);
                    emitted += 1;
                }
                if emitted < count {
                    decoded.push(b2);
                    emitted += 1;
                }
                j += 4;
            }
        }
        if !found_end {
            emit_diag(sys, program_name, None, b"no end line");
            return Err(1);
        }
    }

    let target = override_out.unwrap_or(header_path);
    if target == b"-" || target == b"/dev/stdout" {
        write_stdout_checked(sys, program_name, &decoded, 1)?;
        return Ok(());
    }

    if let Ok(_) = sys.stat(target, true) {
        if let Err(e) = sys.euidaccess(target, 2) {
            emit_diag(sys, program_name, Some(e), target);
            return Err(1);
        }
    }

    if let Err(e) = write_all_file_mode(sys, target, &decoded, mode, false) {
        emit_diag(sys, program_name, Some(e), target);
        return Err(1);
    }
    if let Err(e) = sys.chmod_path(target, mode & 0o7777) {
        emit_diag(sys, program_name, Some(e), target);
        return Err(1);
    }
    Ok(())
}

pub fn run_uudecode(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut override_out: Option<&[u8]> = None;
    let mut idx = 0usize;

    while idx < args.len() {
        let arg = args[idx];
        if arg == b"--" {
            idx += 1;
            break;
        }
        if !arg.starts_with(b"-") || arg == b"-" {
            break;
        }
        if arg == b"-o" {
            idx += 1;
            if idx >= args.len() {
                emit_diag(sys, program_name, None, b"option requires an argument -- 'o'");
                return 1;
            }
            override_out = Some(args[idx]);
        } else if let Some(rest) = arg.strip_prefix(b"-o") {
            override_out = Some(rest);
        } else {
            let msg = format!("invalid option -- '{}'", arg[1] as char);
            emit_diag(sys, program_name, None, msg.as_bytes());
            return 1;
        }
        idx += 1;
    }

    let files = &args[idx..];
    let mut exit_code = 0i32;

    if files.is_empty() {
        match read_all_stdin(sys) {
            Ok(data) => {
                if decode_uudecode_input(program_name, &data, override_out, sys).is_err() {
                    exit_code = 1;
                }
            }
            Err(e) => {
                emit_diag(sys, program_name, Some(e), b"stdin");
                return 1;
            }
        }
    } else {
        for &path in files {
            match read_input_or_stdin(path, sys) {
                Ok(data) => {
                    if decode_uudecode_input(program_name, &data, override_out, sys).is_err() {
                        exit_code = 1;
                    }
                }
                Err(e) => {
                    emit_diag(sys, program_name, Some(e), path);
                    exit_code = 1;
                }
            }
        }
    }

    finish_stdout(sys, program_name, exit_code, 1)
}

// ---------------------------------------------------------------------------
// 4. compress — POSIX LZW .Z encoder & decoder (+ deflate/gzip support)
// ---------------------------------------------------------------------------

const LZW_MAGIC_0: u8 = 0x1f;
const LZW_MAGIC_1: u8 = 0x9d;
const LZW_CLEAR_CODE: usize = 256;
const LZW_FIRST_CODE: usize = 257;
const LZW_HTAB_SIZE: usize = 131_072; // power of 2 >= 2 * 65536
const LZW_CHECK_GAP: usize = 10_000;

struct LzwBitWriter<'a> {
    out: &'a mut Vec<u8>,
    chunk: [u8; 18],
    bit_off: usize,
    n_bits: usize,
    maxbits: usize,
    maxcode: usize,
    maxmaxcode: usize,
}

impl<'a> LzwBitWriter<'a> {
    fn new(out: &'a mut Vec<u8>, maxbits: usize) -> Self {
        let n_bits = 9usize;
        let maxmaxcode = 1usize << maxbits;
        let maxcode = if n_bits == maxbits {
            maxmaxcode
        } else {
            (1usize << n_bits) - 1
        };
        Self {
            out,
            chunk: [0u8; 18],
            bit_off: 0,
            n_bits,
            maxbits,
            maxcode,
            maxmaxcode,
        }
    }

    fn flush_full_chunk(&mut self) {
        if self.bit_off > 0 {
            self.out.extend_from_slice(&self.chunk[..self.n_bits]);
            self.chunk.fill(0);
            self.bit_off = 0;
        }
    }

    fn maybe_bump_bits(&mut self, free_ent: usize) {
        if free_ent > self.maxcode && self.n_bits < self.maxbits {
            self.flush_full_chunk();
            self.n_bits += 1;
            self.maxcode = if self.n_bits == self.maxbits {
                self.maxmaxcode
            } else {
                (1usize << self.n_bits) - 1
            };
        }
    }

    fn write_code(&mut self, code: usize, free_ent: usize) {
        let byte_idx = self.bit_off >> 3;
        let shift = self.bit_off & 7;
        let v = (code as u32) << shift;
        self.chunk[byte_idx] |= (v & 0xff) as u8;
        self.chunk[byte_idx + 1] |= ((v >> 8) & 0xff) as u8;
        self.chunk[byte_idx + 2] |= ((v >> 16) & 0xff) as u8;
        self.bit_off += self.n_bits;
        if self.bit_off == self.n_bits * 8 {
            self.out.extend_from_slice(&self.chunk[..self.n_bits]);
            self.chunk.fill(0);
            self.bit_off = 0;
        }
        self.maybe_bump_bits(free_ent);
    }

    fn reset_after_clear(&mut self) {
        self.flush_full_chunk();
        self.n_bits = 9;
        self.maxcode = if self.n_bits == self.maxbits {
            self.maxmaxcode
        } else {
            (1usize << self.n_bits) - 1
        };
    }

    fn finish(&mut self) {
        if self.bit_off > 0 {
            let nbytes = (self.bit_off + 7) >> 3;
            self.out.extend_from_slice(&self.chunk[..nbytes]);
            self.chunk.fill(0);
            self.bit_off = 0;
        }
    }
}

pub fn lzw_compress_bytes(input: &[u8], maxbits: usize) -> Vec<u8> {
    let bits = maxbits.clamp(9, 16);
    let mut out = Vec::with_capacity(input.len() + 16);
    out.push(LZW_MAGIC_0);
    out.push(LZW_MAGIC_1);
    out.push(0x80 | (bits as u8));

    if input.is_empty() {
        return out;
    }

    let maxmaxcode = 1usize << bits;
    let mut hkeys = vec![0u32; LZW_HTAB_SIZE];
    let mut hvals = vec![0u16; LZW_HTAB_SIZE];
    let hmask = LZW_HTAB_SIZE - 1;

    let mut writer = LzwBitWriter::new(&mut out, bits);
    let mut free_ent = LZW_FIRST_CODE;
    let mut ent = input[0] as usize;
    let mut in_count = 1usize;
    let mut checkpoint = LZW_CHECK_GAP;
    let mut old_ratio = 0usize;

    for &b in &input[1..] {
        in_count += 1;
        let fcode = ((ent as u32) << 8) | (b as u32);
        let mut idx = (((b as usize) << 8) ^ ent) & hmask;
        let mut step = 1usize;
        let mut found = None;

        loop {
            let val = hvals[idx];
            if val == 0 {
                break;
            }
            if hkeys[idx] == fcode {
                found = Some(val as usize);
                break;
            }
            idx = (idx + step) & hmask;
            step = (step + 2) & hmask;
            if step == 0 {
                step = 1;
            }
        }

        if let Some(code) = found {
            ent = code;
            continue;
        }

        writer.write_code(ent, free_ent);
        ent = b as usize;

        if free_ent < maxmaxcode {
            hkeys[idx] = fcode;
            hvals[idx] = free_ent as u16;
            free_ent += 1;
        } else if in_count >= checkpoint {
            checkpoint = in_count + LZW_CHECK_GAP;
            let out_bytes = writer.out.len().max(1);
            let ratio = if in_count > (usize::MAX >> 8) {
                (in_count >> 8) / (out_bytes >> 8).max(1)
            } else {
                (in_count << 8) / out_bytes
            };
            if ratio > old_ratio {
                old_ratio = ratio;
            } else {
                old_ratio = 0;
                hvals.fill(0);
                writer.write_code(LZW_CLEAR_CODE, free_ent);
                writer.reset_after_clear();
                free_ent = LZW_FIRST_CODE;
            }
        }
    }

    writer.write_code(ent, free_ent);
    writer.finish();
    out
}

pub fn lzw_decompress_bytes(src: &[u8]) -> Result<Vec<u8>, &'static str> {
    if src.len() < 3 || src[0] != LZW_MAGIC_0 || src[1] != LZW_MAGIC_1 {
        return Err("not in compressed format");
    }
    let flags = src[2];
    let block_mode = (flags & 0x80) != 0;
    let maxbits = (flags & 0x1f) as usize;
    if !(9..=16).contains(&maxbits) {
        return Err("compressed with unsupported number of bits");
    }

    let maxmaxcode = 1usize << maxbits;
    let mut prefix = vec![0u16; maxmaxcode];
    let mut suffix = vec![0u8; maxmaxcode];
    for i in 0..256 {
        suffix[i] = i as u8;
    }

    let mut n_bits = 9usize;
    let mut maxcode = if n_bits == maxbits {
        maxmaxcode
    } else {
        (1usize << n_bits) - 1
    };
    let mut free_ent = if block_mode {
        LZW_FIRST_CODE
    } else {
        LZW_CLEAR_CODE
    };

    let data = &src[3..];
    let total_bits = data.len() * 8;
    let mut bit_off = 0usize;
    let mut out = Vec::new();
    let mut oldcode: isize = -1;
    let mut finchar = 0u8;
    let mut stack = Vec::new();

    let read_code = |bit_off: &mut usize, n_bits: usize| -> Option<usize> {
        if *bit_off + n_bits > total_bits {
            return None;
        }
        let byte_idx = *bit_off >> 3;
        let bit_shift = *bit_off & 7;
        let mut v = data[byte_idx] as u32;
        if byte_idx + 1 < data.len() {
            v |= (data[byte_idx + 1] as u32) << 8;
        }
        if byte_idx + 2 < data.len() {
            v |= (data[byte_idx + 2] as u32) << 16;
        }
        let mask = (1u32 << n_bits) - 1;
        let c = ((v >> bit_shift) & mask) as usize;
        *bit_off += n_bits;
        Some(c)
    };

    while let Some(code_in) = read_code(&mut bit_off, n_bits) {
        let mut code = code_in;
        if oldcode == -1 {
            if code >= 256 {
                return Err("corrupt input");
            }
            finchar = code as u8;
            out.push(finchar);
            oldcode = code as isize;
            continue;
        }

        if code == LZW_CLEAR_CODE && block_mode {
            prefix[..256].fill(0);
            free_ent = LZW_CLEAR_CODE;
            let align = n_bits * 8;
            let rem = bit_off % align;
            if rem != 0 {
                bit_off += align - rem;
            }
            n_bits = 9;
            maxcode = if n_bits == maxbits {
                maxmaxcode
            } else {
                (1usize << n_bits) - 1
            };
            let Some(next) = read_code(&mut bit_off, n_bits) else {
                break;
            };
            if free_ent < maxmaxcode {
                prefix[free_ent] = oldcode as u16;
                suffix[free_ent] = finchar;
                free_ent += 1;
            }
            code = next;
        }

        let incode = code;
        stack.clear();
        if code >= free_ent {
            if code > free_ent {
                return Err("corrupt input");
            }
            stack.push(finchar);
            code = oldcode as usize;
        }
        while code >= 256 {
            if code >= maxmaxcode || stack.len() >= maxmaxcode {
                return Err("corrupt input");
            }
            stack.push(suffix[code]);
            code = prefix[code] as usize;
        }
        finchar = suffix[code];
        stack.push(finchar);
        for &b in stack.iter().rev() {
            out.push(b);
        }

        if free_ent < maxmaxcode {
            prefix[free_ent] = oldcode as u16;
            suffix[free_ent] = finchar;
            free_ent += 1;
            if free_ent > maxcode && n_bits < maxbits {
                let align = n_bits * 8;
                let rem = bit_off % align;
                if rem != 0 {
                    bit_off += align - rem;
                }
                n_bits += 1;
                maxcode = if n_bits == maxbits {
                    maxmaxcode
                } else {
                    (1usize << n_bits) - 1
                };
            }
        }
        oldcode = incode as isize;
    }

    Ok(out)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CompressAlgo {
    Lzw,
    Gzip,
}

fn confirm_overwrite(sys: &mut dyn Sys, program_name: &[u8], out_path: &[u8]) -> bool {
    if sys.is_tty(0) {
        let mut prompt = Vec::with_capacity(out_path.len() + 32);
        prompt.extend_from_slice(out_path);
        prompt.extend_from_slice(b" already exists; do you wish to overwrite (y or n)? ");
        emit_stderr(sys, &prompt);
        read_yesno(sys)
    } else {
        let mut msg = out_path.to_vec();
        msg.extend_from_slice(b": already exists");
        emit_diag(sys, program_name, None, &msg);
        false
    }
}

fn decompress_auto(data: &[u8]) -> Result<Vec<u8>, &'static str> {
    if data.len() >= 2 && data[0] == LZW_MAGIC_0 && data[1] == LZW_MAGIC_1 {
        lzw_decompress_bytes(data)
    } else if data.len() >= 2 && data[0] == 0x1f && data[1] == 0x8b {
        gzip_decompress_bytes(data).map_err(|()| "corrupt gzip input")
    } else {
        Err("not in compressed format")
    }
}

pub fn run_compress(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut to_stdout = false;
    let mut decompress = false;
    let mut force = false;
    let mut verbose = false;
    let mut bits_arg: Option<u64> = None;
    let mut algo = CompressAlgo::Lzw;
    let mut unsupported_algo: Option<&[u8]> = None;

    let mut idx = 0usize;
    while idx < args.len() {
        let arg = args[idx];
        if arg == b"--" {
            idx += 1;
            break;
        }
        if !arg.starts_with(b"-") || arg == b"-" {
            break;
        }
        let mut j = 1usize;
        while j < arg.len() {
            match arg[j] {
                b'c' => to_stdout = true,
                b'd' => decompress = true,
                b'f' => force = true,
                b'v' => verbose = true,
                b'g' => {
                    algo = CompressAlgo::Gzip;
                    unsupported_algo = None;
                }
                b'b' => {
                    let Some(val) = take_opt_arg(args, &mut idx, arg, j, b'b', program_name, sys)
                    else {
                        return 1;
                    };
                    let Some(v) = parse_u64_ascii(val) else {
                        emit_diag(sys, program_name, None, b"invalid -b value");
                        return 1;
                    };
                    bits_arg = Some(v);
                    break;
                }
                b'm' => {
                    let Some(val) = take_opt_arg(args, &mut idx, arg, j, b'm', program_name, sys)
                    else {
                        return 1;
                    };
                    if val.eq_ignore_ascii_case(b"lzw") {
                        algo = CompressAlgo::Lzw;
                        unsupported_algo = None;
                    } else if val.eq_ignore_ascii_case(b"deflate")
                        || val.eq_ignore_ascii_case(b"gzip")
                    {
                        algo = CompressAlgo::Gzip;
                        unsupported_algo = None;
                    } else {
                        unsupported_algo = Some(val);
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
        idx += 1;
    }

    if let Some(name) = unsupported_algo {
        let mut msg = Vec::from(&b"unsupported compression algorithm: "[..]);
        msg.extend_from_slice(name);
        emit_diag(sys, program_name, None, &msg);
        return 3;
    }

    if !decompress && algo != CompressAlgo::Lzw {
        emit_diag(
            sys,
            program_name,
            None,
            b"compression algorithm not supported; only lzw is supported for compression",
        );
        return 3;
    }

    let level_or_bits = match algo {
        CompressAlgo::Lzw => {
            let b = bits_arg.unwrap_or(16);
            if !(9..=16).contains(&b) {
                emit_diag(sys, program_name, None, b"bits must be between 9 and 16");
                return 1;
            }
            b as usize
        }
        CompressAlgo::Gzip => {
            let b = bits_arg.unwrap_or(6);
            if !(1..=9).contains(&b) {
                emit_diag(sys, program_name, None, b"compression level must be between 1 and 9");
                return 1;
            }
            b as usize
        }
    };

    let files = &args[idx..];
    let suffix: &[u8] = match algo {
        CompressAlgo::Lzw => b".Z",
        CompressAlgo::Gzip => b".gz",
    };

    let mut exit_code = 0i32;

    if files.is_empty() {
        let input = match read_all_stdin(sys) {
            Ok(d) => d,
            Err(e) => {
                emit_diag(sys, program_name, Some(e), b"stdin");
                return 1;
            }
        };
        let out = if decompress {
            match decompress_auto(&input) {
                Ok(d) => d,
                Err(e) => {
                    emit_diag(sys, program_name, None, e.as_bytes());
                    return 1;
                }
            }
        } else {
            lzw_compress_bytes(&input, level_or_bits)
        };
        if let Err(rc) = write_stdout_checked(sys, program_name, &out, 1) {
            return rc;
        }
        return 0;
    }

    for &file in files {
        if file == b"-" {
            let input = match read_all_stdin(sys) {
                Ok(d) => d,
                Err(e) => {
                    emit_diag(sys, program_name, Some(e), b"stdin");
                    exit_code = 1;
                    continue;
                }
            };
            let out = if decompress {
                match decompress_auto(&input) {
                    Ok(d) => d,
                    Err(e) => {
                        emit_diag(sys, program_name, None, e.as_bytes());
                        exit_code = 1;
                        continue;
                    }
                }
            } else {
                lzw_compress_bytes(&input, level_or_bits)
            };
            if let Err(rc) = write_stdout_checked(sys, program_name, &out, 1) {
                return rc;
            }
            continue;
        }

        if decompress {
            let (in_path, out_path): (Vec<u8>, Vec<u8>) = if to_stdout {
                (file.to_vec(), Vec::new())
            } else if let Some(stem) = file.strip_suffix(b".Z") {
                (file.to_vec(), stem.to_vec())
            } else if let Some(stem) = file.strip_suffix(b".gz") {
                (file.to_vec(), stem.to_vec())
            } else if sys.stat(file, true).is_err() {
                let mut zpath = file.to_vec();
                zpath.extend_from_slice(suffix);
                (zpath, file.to_vec())
            } else {
                emit_diag(sys, program_name, None, b"unknown suffix -- unchanged");
                exit_code = 1;
                continue;
            };

            let raw = match sys.read_file(&in_path) {
                Ok(d) => d,
                Err(e) => {
                    emit_diag(sys, program_name, Some(e), &in_path);
                    exit_code = 1;
                    continue;
                }
            };
            let dec = match decompress_auto(&raw) {
                Ok(d) => d,
                Err(e) => {
                    let mut msg = in_path.clone();
                    msg.extend_from_slice(b": ");
                    msg.extend_from_slice(e.as_bytes());
                    emit_diag(sys, program_name, None, &msg);
                    exit_code = 1;
                    continue;
                }
            };

            if to_stdout {
                if let Err(rc) = write_stdout_checked(sys, program_name, &dec, 1) {
                    return rc;
                }
                continue;
            }

            if !force && sys.stat(&out_path, false).is_ok() && !confirm_overwrite(sys, program_name, &out_path) {
                exit_code = 1;
                continue;
            }
            if force {
                let _ = sys.unlink(&out_path);
            }
            let st = sys.stat(&in_path, true).ok();
            let mode = st.map(|s| s.mode & 0o777).unwrap_or(0o644);
            if let Err(e) = write_all_file_mode(sys, &out_path, &dec, mode, !force) {
                emit_diag(sys, program_name, Some(e), &out_path);
                exit_code = 1;
                continue;
            }
            let _ = sys.chmod_path(&out_path, mode);
            if let Some(s) = st {
                let _ = sys.utimensat_path(
                    None,
                    Some(&out_path),
                    Some([(s.atime_sec, s.atime_nsec), (s.mtime_sec, s.mtime_nsec)]),
                    true,
                );
                let _ = sys.chown_path(&out_path, Some(s.uid), Some(s.gid), true);
            }
            if let Err(e) = sys.unlink(&in_path) {
                if !force {
                    let _ = sys.unlink(&out_path);
                    emit_diag(sys, program_name, Some(e), &in_path);
                    exit_code = 1;
                    continue;
                }
            }
            if verbose {
                let mut msg = Vec::new();
                msg.extend_from_slice(&in_path);
                msg.extend_from_slice(b": -- replaced with ");
                msg.extend_from_slice(&out_path);
                msg.push(b'\n');
                emit_stderr(sys, &msg);
            }
        } else {
            if !to_stdout && file.ends_with(suffix) {
                if verbose {
                    let mut msg = file.to_vec();
                    msg.extend_from_slice(b": already has suffix -- unchanged\n");
                    emit_stderr(sys, &msg);
                }
                continue;
            }
            let raw = match sys.read_file(file) {
                Ok(d) => d,
                Err(e) => {
                    emit_diag(sys, program_name, Some(e), file);
                    exit_code = 1;
                    continue;
                }
            };
            let comp = lzw_compress_bytes(&raw, level_or_bits);
            if to_stdout {
                if let Err(rc) = write_stdout_checked(sys, program_name, &comp, 1) {
                    return rc;
                }
                continue;
            }

            let mut out_path = file.to_vec();
            out_path.extend_from_slice(suffix);
            let name_max = sys.statfs_namelen(file).unwrap_or(255);
            if basename_bytes(&out_path).len() > name_max {
                emit_diag(sys, program_name, Some(36), &out_path);
                exit_code = 1;
                continue;
            }

            if !force && comp.len() >= raw.len() {
                if verbose {
                    let mut msg = file.to_vec();
                    msg.extend_from_slice(b": -- file unchanged\n");
                    emit_stderr(sys, &msg);
                }
                if exit_code == 0 {
                    exit_code = 2;
                }
                continue;
            }

            if !force && sys.stat(&out_path, false).is_ok() && !confirm_overwrite(sys, program_name, &out_path) {
                exit_code = 1;
                continue;
            }
            if force {
                let _ = sys.unlink(&out_path);
            }

            let st = sys.stat(file, true).ok();
            let mode = st.map(|s| s.mode & 0o777).unwrap_or(0o644);
            if let Err(e) = write_all_file_mode(sys, &out_path, &comp, mode, !force) {
                emit_diag(sys, program_name, Some(e), &out_path);
                exit_code = 1;
                continue;
            }
            let _ = sys.chmod_path(&out_path, mode);
            if let Some(s) = st {
                let _ = sys.utimensat_path(
                    None,
                    Some(&out_path),
                    Some([(s.atime_sec, s.atime_nsec), (s.mtime_sec, s.mtime_nsec)]),
                    true,
                );
                let _ = sys.chown_path(&out_path, Some(s.uid), Some(s.gid), true);
            }
            if let Err(e) = sys.unlink(file) {
                if !force {
                    let _ = sys.unlink(&out_path);
                    emit_diag(sys, program_name, Some(e), file);
                    exit_code = 1;
                    continue;
                }
            }
            if verbose {
                let pct = if raw.is_empty() {
                    0.0
                } else {
                    ((raw.len() as f64 - comp.len() as f64) / raw.len() as f64) * 100.0
                };
                let mut msg = Vec::new();
                msg.extend_from_slice(file);
                msg.extend_from_slice(format!(": Compression: {pct:.2}% -- replaced with ").as_bytes());
                msg.extend_from_slice(&out_path);
                msg.push(b'\n');
                emit_stderr(sys, &msg);
            }
        }
    }

    finish_stdout(sys, program_name, exit_code, 1)
}

// ---------------------------------------------------------------------------
// 5. getconf — get configuration values
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum GetconfSpec {
    Default,
    Ilp32Off32,
    Lp64Off64,
}

fn parse_getconf_spec(spec: &[u8]) -> Option<GetconfSpec> {
    match spec {
        b"POSIX_V8_LP64_OFF64"
        | b"POSIX_V7_LP64_OFF64"
        | b"POSIX_V6_LP64_OFF64"
        | b"XBS5_LP64_OFF64"
        | b"POSIX_V8_LPBIG_OFFBIG"
        | b"POSIX_V7_LPBIG_OFFBIG"
        | b"POSIX_V6_LPBIG_OFFBIG"
        | b"XBS5_LPBIG_OFFBIG" => Some(GetconfSpec::Lp64Off64),
        b"POSIX_V8_ILP32_OFF32"
        | b"POSIX_V7_ILP32_OFF32"
        | b"POSIX_V6_ILP32_OFF32"
        | b"XBS5_ILP32_OFF32"
        | b"POSIX_V8_ILP32_OFFBIG"
        | b"POSIX_V7_ILP32_OFFBIG"
        | b"POSIX_V6_ILP32_OFFBIG"
        | b"XBS5_ILP32_OFFBIG" => Some(GetconfSpec::Ilp32Off32),
        _ => None,
    }
}

fn lookup_system_var(name: &[u8], spec: GetconfSpec, sys: &dyn Sys) -> Option<String> {
    let long_bits = match spec {
        GetconfSpec::Ilp32Off32 => 32i64,
        GetconfSpec::Default | GetconfSpec::Lp64Off64 => usize::BITS as i64,
    };
    let word_bits = 32i64;
    let long_max = if long_bits == 32 {
        i32::MAX as i64
    } else {
        i64::MAX
    };
    let long_min = if long_bits == 32 {
        i32::MIN as i64
    } else {
        i64::MIN
    };
    let ulong_max: u64 = if long_bits == 32 {
        u32::MAX as u64
    } else {
        u64::MAX
    };

    let s = match name {
        b"PATH" | b"CS_PATH" | b"_CS_PATH" => String::from("/bin:/usr/bin"),
        b"POSIX_V8_ILP32_OFF32_CFLAGS"
        | b"POSIX_V7_ILP32_OFF32_CFLAGS"
        | b"POSIX_V6_ILP32_OFF32_CFLAGS"
        | b"XBS5_ILP32_OFF32_CFLAGS" => String::from("-m32"),
        b"POSIX_V8_ILP32_OFF32_LDFLAGS"
        | b"POSIX_V7_ILP32_OFF32_LDFLAGS"
        | b"POSIX_V6_ILP32_OFF32_LDFLAGS"
        | b"XBS5_ILP32_OFF32_LDFLAGS" => String::from("-m32"),
        b"POSIX_V8_ILP32_OFF32_LIBS"
        | b"POSIX_V7_ILP32_OFF32_LIBS"
        | b"POSIX_V6_ILP32_OFF32_LIBS"
        | b"XBS5_ILP32_OFF32_LIBS"
        | b"POSIX_V8_ILP32_OFF32_LINTFLAGS"
        | b"POSIX_V7_ILP32_OFF32_LINTFLAGS"
        | b"POSIX_V6_ILP32_OFF32_LINTFLAGS"
        | b"XBS5_ILP32_OFF32_LINTFLAGS"
        | b"POSIX_V8_LP64_OFF64_CFLAGS"
        | b"POSIX_V8_LP64_OFF64_LDFLAGS"
        | b"POSIX_V8_LP64_OFF64_LIBS"
        | b"POSIX_V8_LP64_OFF64_LINTFLAGS"
        | b"POSIX_V7_LP64_OFF64_CFLAGS"
        | b"POSIX_V7_LP64_OFF64_LDFLAGS"
        | b"POSIX_V7_LP64_OFF64_LIBS"
        | b"POSIX_V7_LP64_OFF64_LINTFLAGS"
        | b"POSIX_V6_LP64_OFF64_CFLAGS"
        | b"POSIX_V6_LP64_OFF64_LDFLAGS"
        | b"POSIX_V6_LP64_OFF64_LIBS"
        | b"POSIX_V6_LP64_OFF64_LINTFLAGS"
        | b"LFS_CFLAGS"
        | b"LFS_LDFLAGS"
        | b"LFS_LIBS"
        | b"LFS_LINTFLAGS" => String::new(),
        b"LFS64_CFLAGS" => String::from("-D_LARGEFILE64_SOURCE"),
        b"_POSIX_VERSION" => String::from("202405"),
        b"_POSIX2_VERSION" | b"POSIX2_VERSION" => String::from("202405"),
        b"_XOPEN_VERSION" => String::from("800"),
        b"_XOPEN_UNIX" => String::from("1"),
        b"ARG_MAX" => String::from("2097152"),
        b"CHILD_MAX" => String::from("4096"),
        b"CLK_TCK" => String::from("100"),
        b"HOST_NAME_MAX" => String::from("64"),
        b"LINE_MAX" | b"POSIX2_LINE_MAX" | b"_POSIX2_LINE_MAX" => String::from("2048"),
        b"LOGIN_NAME_MAX" => String::from("256"),
        b"NGROUPS_MAX" => String::from("65536"),
        b"OPEN_MAX" => String::from("1024"),
        b"PAGESIZE" | b"PAGE_SIZE" => format!("{}", sys.page_size()),
        b"RE_DUP_MAX" | b"POSIX2_RE_DUP_MAX" | b"_POSIX2_RE_DUP_MAX" => String::from("32767"),
        b"SYMLOOP_MAX" => String::from("40"),
        b"TTY_NAME_MAX" => String::from("32"),
        b"TZNAME_MAX" => String::from("6"),
        b"STREAM_MAX" => String::from("16"),
        b"ATEXIT_MAX" => String::from("2147483647"),
        b"IOV_MAX" => String::from("1024"),
        b"BC_BASE_MAX" | b"POSIX2_BC_BASE_MAX" | b"_POSIX2_BC_BASE_MAX" => String::from("99"),
        b"BC_DIM_MAX" | b"POSIX2_BC_DIM_MAX" | b"_POSIX2_BC_DIM_MAX" => String::from("2048"),
        b"BC_SCALE_MAX" | b"POSIX2_BC_SCALE_MAX" | b"_POSIX2_BC_SCALE_MAX" => String::from("99"),
        b"BC_STRING_MAX" | b"POSIX2_BC_STRING_MAX" | b"_POSIX2_BC_STRING_MAX" => {
            String::from("1000")
        }
        b"COLL_WEIGHTS_MAX" | b"POSIX2_COLL_WEIGHTS_MAX" | b"_POSIX2_COLL_WEIGHTS_MAX" => {
            String::from("255")
        }
        b"EXPR_NEST_MAX" | b"POSIX2_EXPR_NEST_MAX" | b"_POSIX2_EXPR_NEST_MAX" => {
            String::from("32")
        }
        b"_NPROCESSORS_CONF" => format!("{}", sys.nproc(true)),
        b"_NPROCESSORS_ONLN" => format!("{}", sys.nproc(false)),
        b"LONG_BIT" => format!("{long_bits}"),
        b"WORD_BIT" => format!("{word_bits}"),
        b"CHAR_BIT" => String::from("8"),
        b"CHAR_MIN" | b"SCHAR_MIN" => format!("{}", i8::MIN),
        b"CHAR_MAX" | b"SCHAR_MAX" => format!("{}", i8::MAX),
        b"UCHAR_MAX" => format!("{}", u8::MAX),
        b"SHRT_MIN" => format!("{}", i16::MIN),
        b"SHRT_MAX" => format!("{}", i16::MAX),
        b"USHRT_MAX" => format!("{}", u16::MAX),
        b"INT_MAX" => format!("{}", i32::MAX),
        b"INT_MIN" => format!("{}", i32::MIN),
        b"UINT_MAX" => format!("{}", u32::MAX),
        b"LONG_MAX" | b"SSIZE_MAX" => format!("{long_max}"),
        b"LONG_MIN" => format!("{long_min}"),
        b"ULONG_MAX" | b"SIZE_MAX" => format!("{ulong_max}"),
        b"LLONG_MAX" => format!("{}", i64::MAX),
        b"LLONG_MIN" => format!("{}", i64::MIN),
        b"ULLONG_MAX" => format!("{}", u64::MAX),
        b"_POSIX_ARG_MAX" => String::from("4096"),
        b"_POSIX_CHILD_MAX" => String::from("25"),
        b"_POSIX_HOST_NAME_MAX" => String::from("255"),
        b"_POSIX_LINK_MAX" => String::from("8"),
        b"_POSIX_LOGIN_NAME_MAX" => String::from("9"),
        b"_POSIX_MAX_CANON" => String::from("255"),
        b"_POSIX_MAX_INPUT" => String::from("255"),
        b"_POSIX_NAME_MAX" => String::from("14"),
        b"_POSIX_NGROUPS_MAX" => String::from("8"),
        b"_POSIX_OPEN_MAX" => String::from("20"),
        b"_POSIX_PATH_MAX" => String::from("256"),
        b"_POSIX_PIPE_BUF" => String::from("512"),
        b"_POSIX_RE_DUP_MAX" => String::from("255"),
        b"_POSIX_SSIZE_MAX" => String::from("32767"),
        b"_POSIX_STREAM_MAX" => String::from("8"),
        b"_POSIX_SYMLINK_MAX" => String::from("255"),
        b"_POSIX_SYMLOOP_MAX" => String::from("8"),
        b"_POSIX_TTY_NAME_MAX" => String::from("9"),
        b"_POSIX_TZNAME_MAX" => String::from("6"),
        b"_POSIX_JOB_CONTROL" | b"_POSIX_SAVED_IDS" | b"_POSIX_REGEXP" | b"_POSIX_SHELL" => {
            String::from("1")
        }
        b"_POSIX_THREADS"
        | b"_POSIX_MONOTONIC_CLOCK"
        | b"_POSIX_CLOCK_SELECTION"
        | b"_POSIX_TIMERS"
        | b"_POSIX_FSYNC"
        | b"_POSIX_MAPPED_FILES"
        | b"_POSIX_MEMLOCK"
        | b"_POSIX_MEMORY_PROTECTION"
        | b"_POSIX_SPAWN"
        | b"_POSIX_READER_WRITER_LOCKS"
        | b"_POSIX_SEMAPHORES"
        | b"_POSIX_BARRIERS"
        | b"_POSIX_SPIN_LOCKS"
        | b"_POSIX_TIMEOUTS"
        | b"_POSIX_ADVISORY_INFO"
        | b"_POSIX_CPUTIME"
        | b"_POSIX_THREAD_CPUTIME"
        | b"_POSIX_ASYNCHRONOUS_IO"
        | b"_POSIX_SYNCHRONIZED_IO"
        | b"_POSIX_REALTIME_SIGNALS" => String::from("202405"),
        b"_POSIX2_C_BIND"
        | b"POSIX2_C_BIND"
        | b"_POSIX2_C_DEV"
        | b"POSIX2_C_DEV"
        | b"_POSIX2_CHAR_TERM"
        | b"POSIX2_CHAR_TERM"
        | b"_POSIX2_LOCALEDEF"
        | b"POSIX2_LOCALEDEF"
        | b"_POSIX2_SW_DEV"
        | b"POSIX2_SW_DEV"
        | b"_POSIX2_UPE"
        | b"POSIX2_UPE" => String::from("202405"),
        b"_POSIX2_FORT_RUN" | b"POSIX2_FORT_RUN" | b"_POSIX2_FORT_DEV" | b"POSIX2_FORT_DEV" => {
            String::from("undefined")
        }
        b"_POSIX_V8_LP64_OFF64" | b"_POSIX_V7_LP64_OFF64" | b"_POSIX_V6_LP64_OFF64" => {
            if long_bits == 64 {
                String::from("1")
            } else {
                String::from("undefined")
            }
        }
        b"_POSIX_V8_ILP32_OFF32" | b"_POSIX_V7_ILP32_OFF32" | b"_POSIX_V6_ILP32_OFF32" => {
            if long_bits == 32 {
                String::from("1")
            } else {
                String::from("undefined")
            }
        }
        _ => return None,
    };
    Some(s)
}

fn lookup_path_var(name: &[u8], info: &rustbox_sys::StatFsInfo) -> Option<String> {
    let s = match name {
        b"NAME_MAX" => format!("{}", if info.namelen > 0 { info.namelen } else { 255 }),
        b"PATH_MAX" => String::from("4096"),
        b"PIPE_BUF" => String::from("4096"),
        b"LINK_MAX" => String::from(if info.f_type == 0xef53 { "65000" } else { "32000" }),
        b"FILESIZEBITS" => String::from("64"),
        b"SYMLINK_MAX" => String::from("4096"),
        b"MAX_CANON" => String::from("255"),
        b"MAX_INPUT" => String::from("255"),
        b"_POSIX_CHOWN_RESTRICTED" => String::from("1"),
        b"_POSIX_NO_TRUNC" => String::from("1"),
        b"_POSIX_VDISABLE" => String::from("0"),
        b"_POSIX_ASYNC_IO" | b"_POSIX_SYNC_IO" | b"_POSIX2_SYMLINKS" => String::from("1"),
        b"_POSIX_PRIO_IO" => String::from("undefined"),
        b"POSIX_ALLOC_SIZE_MIN"
        | b"_POSIX_ALLOC_SIZE_MIN"
        | b"POSIX_REC_INCR_XFER_SIZE"
        | b"POSIX_REC_MAX_XFER_SIZE"
        | b"POSIX_REC_MIN_XFER_SIZE"
        | b"POSIX_REC_XFER_ALIGN" => format!("{}", info.bsize.max(4096)),
        _ => return None,
    };
    Some(s)
}

const ALL_SYSTEM_VARS: &[&[u8]] = &[
    b"PATH",
    b"_POSIX_VERSION",
    b"_POSIX2_VERSION",
    b"_XOPEN_VERSION",
    b"ARG_MAX",
    b"CHILD_MAX",
    b"CLK_TCK",
    b"HOST_NAME_MAX",
    b"LINE_MAX",
    b"LOGIN_NAME_MAX",
    b"NGROUPS_MAX",
    b"OPEN_MAX",
    b"PAGESIZE",
    b"PAGE_SIZE",
    b"RE_DUP_MAX",
    b"SYMLOOP_MAX",
    b"TTY_NAME_MAX",
    b"BC_BASE_MAX",
    b"BC_DIM_MAX",
    b"BC_SCALE_MAX",
    b"BC_STRING_MAX",
    b"COLL_WEIGHTS_MAX",
    b"EXPR_NEST_MAX",
    b"_NPROCESSORS_CONF",
    b"_NPROCESSORS_ONLN",
    b"LONG_BIT",
    b"WORD_BIT",
    b"CHAR_BIT",
    b"CHAR_MIN",
    b"CHAR_MAX",
    b"INT_MAX",
    b"INT_MIN",
    b"LONG_MAX",
    b"LONG_MIN",
    b"SSIZE_MAX",
    b"POSIX_V7_ILP32_OFF32_CFLAGS",
    b"POSIX_V7_LP64_OFF64_CFLAGS",
    b"_POSIX_JOB_CONTROL",
    b"_POSIX_SAVED_IDS",
    b"_POSIX_THREADS",
    b"_POSIX_MONOTONIC_CLOCK",
];

const ALL_PATH_VARS: &[&[u8]] = &[
    b"NAME_MAX",
    b"PATH_MAX",
    b"PIPE_BUF",
    b"LINK_MAX",
    b"FILESIZEBITS",
    b"SYMLINK_MAX",
    b"_POSIX_CHOWN_RESTRICTED",
    b"_POSIX_NO_TRUNC",
    b"_POSIX_VDISABLE",
];

pub fn run_getconf(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut spec = GetconfSpec::Default;
    let mut show_all = false;
    let mut idx = 0usize;

    while idx < args.len() {
        let arg = args[idx];
        if arg == b"--" {
            idx += 1;
            break;
        }
        if !arg.starts_with(b"-") || arg == b"-" {
            break;
        }
        if arg == b"-a" {
            show_all = true;
        } else if arg == b"-v" {
            idx += 1;
            if idx >= args.len() {
                emit_diag(sys, program_name, None, b"option requires an argument -- 'v'");
                return 1;
            }
            let Some(parsed) = parse_getconf_spec(args[idx]) else {
                let mut msg = Vec::from(&b"unknown specification: "[..]);
                msg.extend_from_slice(args[idx]);
                emit_diag(sys, program_name, None, &msg);
                return 1;
            };
            spec = parsed;
        } else if let Some(rest) = arg.strip_prefix(b"-v") {
            let Some(parsed) = parse_getconf_spec(rest) else {
                let mut msg = Vec::from(&b"unknown specification: "[..]);
                msg.extend_from_slice(rest);
                emit_diag(sys, program_name, None, &msg);
                return 1;
            };
            spec = parsed;
        } else {
            let msg = format!("invalid option -- '{}'", arg[1] as char);
            emit_diag(sys, program_name, None, msg.as_bytes());
            return 1;
        }
        idx += 1;
    }

    let operands = &args[idx..];
    let mut out = Vec::new();

    if show_all {
        if operands.len() > 1 {
            emit_diag(sys, program_name, None, b"extra operand");
            return 1;
        }
        for &var in ALL_SYSTEM_VARS {
            if let Some(val) = lookup_system_var(var, spec, sys) {
                let name_str = core::str::from_utf8(var).unwrap_or("");
                out.extend_from_slice(format!("{name_str:<34} {val}\n").as_bytes());
            }
        }
        if let Some(&pathname) = operands.first() {
            if let Err(e) = sys.stat(pathname, true) {
                emit_diag(sys, program_name, Some(e), pathname);
                return 1;
            }
            let info = match sys.statfs_info(pathname) {
                Ok(i) => i,
                Err(e) => {
                    emit_diag(sys, program_name, Some(e), pathname);
                    return 1;
                }
            };
            for &var in ALL_PATH_VARS {
                if let Some(val) = lookup_path_var(var, &info) {
                    let name_str = core::str::from_utf8(var).unwrap_or("");
                    out.extend_from_slice(format!("{name_str:<34} {val}\n").as_bytes());
                }
            }
        }
        if let Err(rc) = write_stdout_checked(sys, program_name, &out, 1) {
            return rc;
        }
        return 0;
    }

    match operands.len() {
        0 => {
            emit_diag(sys, program_name, None, b"missing operand");
            return 1;
        }
        1 => {
            let var = operands[0];
            if let Some(val) = lookup_system_var(var, spec, sys) {
                out.extend_from_slice(val.as_bytes());
                out.push(b'\n');
            } else {
                let mut msg = Vec::from(&b"Unrecognized variable `"[..]);
                msg.extend_from_slice(var);
                msg.extend_from_slice(b"'");
                emit_diag(sys, program_name, None, &msg);
                return 1;
            }
        }
        2 => {
            let var = operands[0];
            let pathname = operands[1];
            if let Err(e) = sys.stat(pathname, true) {
                emit_diag(sys, program_name, Some(e), pathname);
                return 1;
            }
            let info = match sys.statfs_info(pathname) {
                Ok(i) => i,
                Err(e) => {
                    emit_diag(sys, program_name, Some(e), pathname);
                    return 1;
                }
            };
            if let Some(val) = lookup_path_var(var, &info) {
                out.extend_from_slice(val.as_bytes());
                out.push(b'\n');
            } else {
                let mut msg = Vec::from(&b"Unrecognized variable `"[..]);
                msg.extend_from_slice(var);
                msg.extend_from_slice(b"'");
                emit_diag(sys, program_name, None, &msg);
                return 1;
            }
        }
        _ => {
            emit_diag(sys, program_name, None, b"extra operand");
            return 1;
        }
    }

    if let Err(rc) = write_stdout_checked(sys, program_name, &out, 1) {
        return rc;
    }
    0
}

// ---------------------------------------------------------------------------
// 6. iconv — codeset conversion
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum BuiltinCodeset {
    Utf8,
    Ascii,
    Iso8859_1,
    Iso8859_2,
    Iso8859_3,
    Iso8859_4,
    Iso8859_5,
    Iso8859_6,
    Iso8859_7,
    Iso8859_8,
    Iso8859_9,
    Iso8859_10,
    Iso8859_11,
    Iso8859_13,
    Iso8859_14,
    Iso8859_15,
    Iso8859_16,
    Cp1252,
    Utf16,
    Utf16Be,
    Utf16Le,
    Utf32,
    Utf32Be,
    Utf32Le,
}

#[rustfmt::skip]
const ISO8859_2_HIGH: [u16; 96] = [
    0x00A0, 0x0104, 0x02D8, 0x0141, 0x00A4, 0x013D, 0x015A, 0x00A7,
    0x00A8, 0x0160, 0x015E, 0x0164, 0x0179, 0x00AD, 0x017D, 0x017B,
    0x00B0, 0x0105, 0x02DB, 0x0142, 0x00B4, 0x013E, 0x015B, 0x02C7,
    0x00B8, 0x0161, 0x015F, 0x0165, 0x017A, 0x02DD, 0x017E, 0x017C,
    0x0154, 0x00C1, 0x00C2, 0x0102, 0x00C4, 0x0139, 0x0106, 0x00C7,
    0x010C, 0x00C9, 0x0118, 0x00CB, 0x011A, 0x00CD, 0x00CE, 0x010E,
    0x0110, 0x0143, 0x0147, 0x00D3, 0x00D4, 0x0150, 0x00D6, 0x00D7,
    0x0158, 0x016E, 0x00DA, 0x0170, 0x00DC, 0x00DD, 0x0162, 0x00DF,
    0x0155, 0x00E1, 0x00E2, 0x0103, 0x00E4, 0x013A, 0x0107, 0x00E7,
    0x010D, 0x00E9, 0x0119, 0x00EB, 0x011B, 0x00ED, 0x00EE, 0x010F,
    0x0111, 0x0144, 0x0148, 0x00F3, 0x00F4, 0x0151, 0x00F6, 0x00F7,
    0x0159, 0x016F, 0x00FA, 0x0171, 0x00FC, 0x00FD, 0x0163, 0x02D9,
];

#[rustfmt::skip]
const ISO8859_3_HIGH: [u16; 96] = [
    0x00A0, 0x0126, 0x02D8, 0x00A3, 0x00A4, 0x0000, 0x0124, 0x00A7,
    0x00A8, 0x0130, 0x015E, 0x011E, 0x0134, 0x00AD, 0x0000, 0x017B,
    0x00B0, 0x0127, 0x00B2, 0x00B3, 0x00B4, 0x00B5, 0x0125, 0x00B7,
    0x00B8, 0x0131, 0x015F, 0x011F, 0x0135, 0x00BD, 0x0000, 0x017C,
    0x00C0, 0x00C1, 0x00C2, 0x0000, 0x00C4, 0x010A, 0x0108, 0x00C7,
    0x00C8, 0x00C9, 0x00CA, 0x00CB, 0x00CC, 0x00CD, 0x00CE, 0x00CF,
    0x0000, 0x00D1, 0x00D2, 0x00D3, 0x00D4, 0x0120, 0x00D6, 0x00D7,
    0x011C, 0x00D9, 0x00DA, 0x00DB, 0x00DC, 0x016C, 0x015C, 0x00DF,
    0x00E0, 0x00E1, 0x00E2, 0x0000, 0x00E4, 0x010B, 0x0109, 0x00E7,
    0x00E8, 0x00E9, 0x00EA, 0x00EB, 0x00EC, 0x00ED, 0x00EE, 0x00EF,
    0x0000, 0x00F1, 0x00F2, 0x00F3, 0x00F4, 0x0121, 0x00F6, 0x00F7,
    0x011D, 0x00F9, 0x00FA, 0x00FB, 0x00FC, 0x016D, 0x015D, 0x02D9,
];

#[rustfmt::skip]
const ISO8859_4_HIGH: [u16; 96] = [
    0x00A0, 0x0104, 0x0138, 0x0156, 0x00A4, 0x0128, 0x013B, 0x00A7,
    0x00A8, 0x0160, 0x0112, 0x0122, 0x0166, 0x00AD, 0x017D, 0x00AF,
    0x00B0, 0x0105, 0x02DB, 0x0157, 0x00B4, 0x0129, 0x013C, 0x02C7,
    0x00B8, 0x0161, 0x0113, 0x0123, 0x0167, 0x014A, 0x017E, 0x014B,
    0x0100, 0x00C1, 0x00C2, 0x00C3, 0x00C4, 0x00C5, 0x00C6, 0x012E,
    0x010C, 0x00C9, 0x0118, 0x00CB, 0x0116, 0x00CD, 0x00CE, 0x012A,
    0x0110, 0x0145, 0x014C, 0x0136, 0x00D4, 0x00D5, 0x00D6, 0x00D7,
    0x00D8, 0x0172, 0x00DA, 0x00DB, 0x00DC, 0x0168, 0x016A, 0x00DF,
    0x0101, 0x00E1, 0x00E2, 0x00E3, 0x00E4, 0x00E5, 0x00E6, 0x012F,
    0x010D, 0x00E9, 0x0119, 0x00EB, 0x0117, 0x00ED, 0x00EE, 0x012B,
    0x0111, 0x0146, 0x014D, 0x0137, 0x00F4, 0x00F5, 0x00F6, 0x00F7,
    0x00F8, 0x0173, 0x00FA, 0x00FB, 0x00FC, 0x0169, 0x016B, 0x02D9,
];

#[rustfmt::skip]
const ISO8859_5_HIGH: [u16; 96] = [
    0x00A0, 0x0401, 0x0402, 0x0403, 0x0404, 0x0405, 0x0406, 0x0407,
    0x0408, 0x0409, 0x040A, 0x040B, 0x040C, 0x00AD, 0x040E, 0x040F,
    0x0410, 0x0411, 0x0412, 0x0413, 0x0414, 0x0415, 0x0416, 0x0417,
    0x0418, 0x0419, 0x041A, 0x041B, 0x041C, 0x041D, 0x041E, 0x041F,
    0x0420, 0x0421, 0x0422, 0x0423, 0x0424, 0x0425, 0x0426, 0x0427,
    0x0428, 0x0429, 0x042A, 0x042B, 0x042C, 0x042D, 0x042E, 0x042F,
    0x0430, 0x0431, 0x0432, 0x0433, 0x0434, 0x0435, 0x0436, 0x0437,
    0x0438, 0x0439, 0x043A, 0x043B, 0x043C, 0x043D, 0x043E, 0x043F,
    0x0440, 0x0441, 0x0442, 0x0443, 0x0444, 0x0445, 0x0446, 0x0447,
    0x0448, 0x0449, 0x044A, 0x044B, 0x044C, 0x044D, 0x044E, 0x044F,
    0x2116, 0x0451, 0x0452, 0x0453, 0x0454, 0x0455, 0x0456, 0x0457,
    0x0458, 0x0459, 0x045A, 0x045B, 0x045C, 0x00A7, 0x045E, 0x045F,
];

#[rustfmt::skip]
const ISO8859_6_HIGH: [u16; 96] = [
    0x00A0, 0x0000, 0x0000, 0x0000, 0x00A4, 0x0000, 0x0000, 0x0000,
    0x0000, 0x0000, 0x0000, 0x0000, 0x060C, 0x00AD, 0x0000, 0x0000,
    0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000,
    0x0000, 0x0000, 0x0000, 0x061B, 0x0000, 0x0000, 0x0000, 0x061F,
    0x0000, 0x0621, 0x0622, 0x0623, 0x0624, 0x0625, 0x0626, 0x0627,
    0x0628, 0x0629, 0x062A, 0x062B, 0x062C, 0x062D, 0x062E, 0x062F,
    0x0630, 0x0631, 0x0632, 0x0633, 0x0634, 0x0635, 0x0636, 0x0637,
    0x0638, 0x0639, 0x063A, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000,
    0x0640, 0x0641, 0x0642, 0x0643, 0x0644, 0x0645, 0x0646, 0x0647,
    0x0648, 0x0649, 0x064A, 0x064B, 0x064C, 0x064D, 0x064E, 0x064F,
    0x0650, 0x0651, 0x0652, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000,
    0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000,
];

#[rustfmt::skip]
const ISO8859_7_HIGH: [u16; 96] = [
    0x00A0, 0x2018, 0x2019, 0x00A3, 0x20AC, 0x20AF, 0x00A6, 0x00A7,
    0x00A8, 0x00A9, 0x037A, 0x00AB, 0x00AC, 0x00AD, 0x0000, 0x2015,
    0x00B0, 0x00B1, 0x00B2, 0x00B3, 0x0384, 0x0385, 0x0386, 0x00B7,
    0x0388, 0x0389, 0x038A, 0x00BB, 0x038C, 0x00BD, 0x038E, 0x038F,
    0x0390, 0x0391, 0x0392, 0x0393, 0x0394, 0x0395, 0x0396, 0x0397,
    0x0398, 0x0399, 0x039A, 0x039B, 0x039C, 0x039D, 0x039E, 0x039F,
    0x03A0, 0x03A1, 0x0000, 0x03A3, 0x03A4, 0x03A5, 0x03A6, 0x03A7,
    0x03A8, 0x03A9, 0x03AA, 0x03AB, 0x03AC, 0x03AD, 0x03AE, 0x03AF,
    0x03B0, 0x03B1, 0x03B2, 0x03B3, 0x03B4, 0x03B5, 0x03B6, 0x03B7,
    0x03B8, 0x03B9, 0x03BA, 0x03BB, 0x03BC, 0x03BD, 0x03BE, 0x03BF,
    0x03C0, 0x03C1, 0x03C2, 0x03C3, 0x03C4, 0x03C5, 0x03C6, 0x03C7,
    0x03C8, 0x03C9, 0x03AA, 0x03CB, 0x03CC, 0x03CD, 0x03CE, 0x0000,
];

#[rustfmt::skip]
const ISO8859_8_HIGH: [u16; 96] = [
    0x00A0, 0x0000, 0x00A2, 0x00A3, 0x00A4, 0x00A5, 0x00A6, 0x00A7,
    0x00A8, 0x00A9, 0x00D7, 0x00AB, 0x00AC, 0x00AD, 0x00AE, 0x00AF,
    0x00B0, 0x00B1, 0x00B2, 0x00B3, 0x00B4, 0x00B5, 0x00B6, 0x00B7,
    0x00B8, 0x00B9, 0x00F7, 0x00BB, 0x00BC, 0x00BD, 0x00BE, 0x0000,
    0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000,
    0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000,
    0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000,
    0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x2017,
    0x05D0, 0x05D1, 0x05D2, 0x05D3, 0x05D4, 0x05D5, 0x05D6, 0x05D7,
    0x05D8, 0x05D9, 0x05DA, 0x05DB, 0x05DC, 0x05DD, 0x05DE, 0x05DF,
    0x05E0, 0x05E1, 0x05E2, 0x05E3, 0x05E4, 0x05E5, 0x05E6, 0x05E7,
    0x05E8, 0x05E9, 0x05EA, 0x0000, 0x0000, 0x200E, 0x200F, 0x0000,
];

#[rustfmt::skip]
const ISO8859_9_HIGH: [u16; 96] = [
    0x00A0, 0x00A1, 0x00A2, 0x00A3, 0x00A4, 0x00A5, 0x00A6, 0x00A7,
    0x00A8, 0x00A9, 0x00AA, 0x00AB, 0x00AC, 0x00AD, 0x00AE, 0x00AF,
    0x00B0, 0x00B1, 0x00B2, 0x00B3, 0x00B4, 0x00B5, 0x00B6, 0x00B7,
    0x00B8, 0x00B9, 0x00BA, 0x00BB, 0x00BC, 0x00BD, 0x00BE, 0x00BF,
    0x00C0, 0x00C1, 0x00C2, 0x00C3, 0x00C4, 0x00C5, 0x00C6, 0x00C7,
    0x00C8, 0x00C9, 0x00CA, 0x00CB, 0x00CC, 0x00CD, 0x00CE, 0x00CF,
    0x011E, 0x00D1, 0x00D2, 0x00D3, 0x00D4, 0x00D5, 0x00D6, 0x00D7,
    0x00D8, 0x00D9, 0x00DA, 0x00DB, 0x00DC, 0x0130, 0x015E, 0x00DF,
    0x00E0, 0x00E1, 0x00E2, 0x00E3, 0x00E4, 0x00E5, 0x00E6, 0x00E7,
    0x00E8, 0x00E9, 0x00EA, 0x00EB, 0x00EC, 0x00ED, 0x00EE, 0x00EF,
    0x011F, 0x00F1, 0x00F2, 0x00F3, 0x00F4, 0x00F5, 0x00F6, 0x00F7,
    0x00F8, 0x00F9, 0x00FA, 0x00FB, 0x00FC, 0x0131, 0x015F, 0x00FF,
];

#[rustfmt::skip]
const ISO8859_10_HIGH: [u16; 96] = [
    0x00A0, 0x0104, 0x0112, 0x0122, 0x012A, 0x0128, 0x0136, 0x00A7,
    0x013B, 0x0110, 0x0160, 0x0166, 0x017D, 0x00AD, 0x016A, 0x014A,
    0x00B0, 0x0105, 0x0113, 0x0123, 0x012B, 0x0129, 0x0137, 0x00B7,
    0x013C, 0x0111, 0x0161, 0x0167, 0x017E, 0x2015, 0x016B, 0x014B,
    0x0100, 0x00C1, 0x00C2, 0x00C3, 0x00C4, 0x00C5, 0x00C6, 0x012E,
    0x010C, 0x00C9, 0x0118, 0x00CB, 0x0116, 0x00CD, 0x00CE, 0x00CF,
    0x00D0, 0x0145, 0x014C, 0x00D3, 0x00D4, 0x00D5, 0x00D6, 0x0168,
    0x00D8, 0x0172, 0x00DA, 0x00DB, 0x00DC, 0x00DD, 0x00DE, 0x00DF,
    0x0101, 0x00E1, 0x00E2, 0x00E3, 0x00E4, 0x00E5, 0x00E6, 0x012F,
    0x010D, 0x00E9, 0x0119, 0x00EB, 0x0117, 0x00ED, 0x00EE, 0x00EF,
    0x00F0, 0x0146, 0x014D, 0x00F3, 0x00F4, 0x00F5, 0x00F6, 0x0169,
    0x00F8, 0x0173, 0x00FA, 0x00FB, 0x00FC, 0x00FD, 0x00FE, 0x0138,
];

#[rustfmt::skip]
const ISO8859_11_HIGH: [u16; 96] = [
    0x00A0, 0x0E01, 0x0E02, 0x0E03, 0x0E04, 0x0E05, 0x0E06, 0x0E07,
    0x0E08, 0x0E09, 0x0E0A, 0x0E0B, 0x0E0C, 0x0E0D, 0x0E0E, 0x0E0F,
    0x0E10, 0x0E11, 0x0E12, 0x0E13, 0x0E14, 0x0E15, 0x0E16, 0x0E17,
    0x0E18, 0x0E19, 0x0E1A, 0x0E1B, 0x0E1C, 0x0E1D, 0x0E1E, 0x0E1F,
    0x0E20, 0x0E21, 0x0E22, 0x0E23, 0x0E24, 0x0E25, 0x0E26, 0x0E27,
    0x0E28, 0x0E29, 0x0E2A, 0x0E2B, 0x0E2C, 0x0E2D, 0x0E2E, 0x0E2F,
    0x0E30, 0x0E31, 0x0E32, 0x0E33, 0x0E34, 0x0E35, 0x0E36, 0x0E37,
    0x0E38, 0x0E39, 0x0E3A, 0x0000, 0x0000, 0x0000, 0x0000, 0x0E3F,
    0x0E40, 0x0E41, 0x0E42, 0x0E43, 0x0E44, 0x0E45, 0x0E46, 0x0E47,
    0x0E48, 0x0E49, 0x0E4A, 0x0E4B, 0x0E4C, 0x0E4D, 0x0E4E, 0x0E4F,
    0x0E50, 0x0E51, 0x0E52, 0x0E53, 0x0E54, 0x0E55, 0x0E56, 0x0E57,
    0x0E58, 0x0E59, 0x0E5A, 0x0E5B, 0x0000, 0x0000, 0x0000, 0x0000,
];

#[rustfmt::skip]
const ISO8859_13_HIGH: [u16; 96] = [
    0x00A0, 0x201D, 0x00A2, 0x00A3, 0x00A4, 0x201E, 0x00A6, 0x00A7,
    0x00D8, 0x00A9, 0x0156, 0x00AB, 0x00AC, 0x00AD, 0x00AE, 0x00C6,
    0x00B0, 0x00B1, 0x00B2, 0x00B3, 0x201C, 0x00B5, 0x00B6, 0x00B7,
    0x00F8, 0x00B9, 0x0157, 0x00BB, 0x00BC, 0x00BD, 0x00BE, 0x00E6,
    0x0104, 0x012E, 0x0100, 0x0106, 0x00C4, 0x00C5, 0x0118, 0x0112,
    0x010C, 0x00C9, 0x0179, 0x0116, 0x0122, 0x0136, 0x012A, 0x013B,
    0x0160, 0x0143, 0x0145, 0x00D3, 0x014C, 0x00D5, 0x00D6, 0x00D7,
    0x0172, 0x0141, 0x015A, 0x016A, 0x00DC, 0x017B, 0x017D, 0x00DF,
    0x0105, 0x012F, 0x0101, 0x0107, 0x00E4, 0x00E5, 0x0119, 0x0113,
    0x010D, 0x00E9, 0x017A, 0x0117, 0x0123, 0x0137, 0x012B, 0x013C,
    0x0161, 0x0144, 0x0146, 0x00F3, 0x014D, 0x00F5, 0x00F6, 0x00F7,
    0x0173, 0x0142, 0x015B, 0x016B, 0x00FC, 0x017C, 0x017E, 0x2019,
];

#[rustfmt::skip]
const ISO8859_14_HIGH: [u16; 96] = [
    0x00A0, 0x1E02, 0x1E03, 0x00A3, 0x010A, 0x010B, 0x1E0A, 0x00A7,
    0x1E80, 0x00A9, 0x1E82, 0x1E0B, 0x1EF2, 0x00AD, 0x00AE, 0x0178,
    0x1E1E, 0x1E1F, 0x0120, 0x0121, 0x1E40, 0x1E41, 0x00B6, 0x1E56,
    0x1E81, 0x1E57, 0x1E83, 0x1E60, 0x1EF3, 0x1E84, 0x1E85, 0x1E61,
    0x00C0, 0x00C1, 0x00C2, 0x00C3, 0x00C4, 0x00C5, 0x00C6, 0x00C7,
    0x00C8, 0x00C9, 0x00CA, 0x00CB, 0x00CC, 0x00CD, 0x00CE, 0x00CF,
    0x0174, 0x00D1, 0x00D2, 0x00D3, 0x00D4, 0x00D5, 0x00D6, 0x1E6A,
    0x00D8, 0x00D9, 0x00DA, 0x00DB, 0x00DC, 0x00DD, 0x0176, 0x00DF,
    0x00E0, 0x00E1, 0x00E2, 0x00E3, 0x00E4, 0x00E5, 0x00E6, 0x00E7,
    0x00E8, 0x00E9, 0x00EA, 0x00EB, 0x00EC, 0x00ED, 0x00EE, 0x00EF,
    0x0175, 0x00F1, 0x00F2, 0x00F3, 0x00F4, 0x00F5, 0x00F6, 0x1E6B,
    0x00F8, 0x00F9, 0x00FA, 0x00FB, 0x00FC, 0x00FD, 0x0177, 0x00FF,
];

#[rustfmt::skip]
const ISO8859_15_HIGH: [u16; 96] = [
    0x00A0, 0x00A1, 0x00A2, 0x00A3, 0x20AC, 0x00A5, 0x0160, 0x00A7,
    0x0161, 0x00A9, 0x00AA, 0x00AB, 0x00AC, 0x00AD, 0x00AE, 0x00AF,
    0x00B0, 0x00B1, 0x00B2, 0x00B3, 0x017D, 0x00B5, 0x00B6, 0x00B7,
    0x017E, 0x00B9, 0x00BA, 0x00BB, 0x0152, 0x0153, 0x0178, 0x00BF,
    0x00C0, 0x00C1, 0x00C2, 0x00C3, 0x00C4, 0x00C5, 0x00C6, 0x00C7,
    0x00C8, 0x00C9, 0x00CA, 0x00CB, 0x00CC, 0x00CD, 0x00CE, 0x00CF,
    0x00D0, 0x00D1, 0x00D2, 0x00D3, 0x00D4, 0x00D5, 0x00D6, 0x00D7,
    0x00D8, 0x00D9, 0x00DA, 0x00DB, 0x00DC, 0x00DD, 0x00DE, 0x00DF,
    0x00E0, 0x00E1, 0x00E2, 0x00E3, 0x00E4, 0x00E5, 0x00E6, 0x00E7,
    0x00E8, 0x00E9, 0x00EA, 0x00EB, 0x00EC, 0x00ED, 0x00EE, 0x00EF,
    0x00F0, 0x00F1, 0x00F2, 0x00F3, 0x00F4, 0x00F5, 0x00F6, 0x00F7,
    0x00F8, 0x00F9, 0x00FA, 0x00FB, 0x00FC, 0x00FD, 0x00FE, 0x00FF,
];

#[rustfmt::skip]
const ISO8859_16_HIGH: [u16; 96] = [
    0x00A0, 0x0104, 0x0105, 0x0141, 0x20AC, 0x201E, 0x0160, 0x00A7,
    0x0161, 0x00A9, 0x0218, 0x00AB, 0x0179, 0x00AD, 0x017A, 0x017B,
    0x00B0, 0x00B1, 0x010C, 0x0142, 0x017D, 0x201D, 0x00B6, 0x00B7,
    0x017E, 0x010D, 0x0219, 0x00BB, 0x0152, 0x0153, 0x0178, 0x017C,
    0x00C0, 0x00C1, 0x00C2, 0x0102, 0x00C4, 0x0106, 0x00C6, 0x00C7,
    0x00C8, 0x00C9, 0x00CA, 0x00CB, 0x00CC, 0x00CD, 0x00CE, 0x00CF,
    0x0110, 0x0143, 0x00D2, 0x00D3, 0x00D4, 0x0150, 0x00D6, 0x015A,
    0x0170, 0x00D9, 0x00DA, 0x00DB, 0x00DC, 0x0118, 0x021A, 0x00DF,
    0x00E0, 0x00E1, 0x00E2, 0x0103, 0x00E4, 0x0107, 0x00E6, 0x00E7,
    0x00E8, 0x00E9, 0x00EA, 0x00EB, 0x00EC, 0x00ED, 0x00EE, 0x00EF,
    0x0111, 0x0144, 0x00F2, 0x00F3, 0x00F4, 0x0151, 0x00F6, 0x015B,
    0x0171, 0x00F9, 0x00FA, 0x00FB, 0x00FC, 0x0119, 0x021B, 0x00FF,
];

#[rustfmt::skip]
const CP1252_80_9F: [u16; 32] = [
    0x20AC, 0x0000, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021,
    0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0x0000, 0x017D, 0x0000,
    0x0000, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014,
    0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0x0000, 0x017E, 0x0178,
];

fn lookup_builtin_codeset(name: &[u8]) -> Option<BuiltinCodeset> {
    let mut norm = Vec::with_capacity(name.len());
    for &b in name {
        if b != b'/' && b != b' ' {
            norm.push(b.to_ascii_uppercase());
        }
    }
    match norm.as_slice() {
        b"UTF-8" | b"UTF8" => Some(BuiltinCodeset::Utf8),
        b"ASCII" | b"US-ASCII" | b"USASCII" | b"ANSI_X3.4-1968" | b"ANSI_X3.4-1986"
        | b"ISO646-US" | b"US" | b"ISO-IR-6" => Some(BuiltinCodeset::Ascii),
        b"ISO-8859-1" | b"ISO8859-1" | b"ISO_8859-1" | b"ISO88591" | b"LATIN1" | b"L1"
        | b"ISO-IR-100" | b"8859-1" => Some(BuiltinCodeset::Iso8859_1),
        b"ISO-8859-2" | b"ISO8859-2" | b"ISO_8859-2" | b"ISO88592" | b"LATIN2" | b"L2" => {
            Some(BuiltinCodeset::Iso8859_2)
        }
        b"ISO-8859-3" | b"ISO8859-3" | b"ISO_8859-3" | b"ISO88593" | b"LATIN3" | b"L3" => {
            Some(BuiltinCodeset::Iso8859_3)
        }
        b"ISO-8859-4" | b"ISO8859-4" | b"ISO_8859-4" | b"ISO88594" | b"LATIN4" | b"L4" => {
            Some(BuiltinCodeset::Iso8859_4)
        }
        b"ISO-8859-5" | b"ISO8859-5" | b"ISO_8859-5" | b"ISO88595" | b"CYRILLIC" => {
            Some(BuiltinCodeset::Iso8859_5)
        }
        b"ISO-8859-6" | b"ISO8859-6" | b"ISO_8859-6" | b"ISO88596" | b"ARABIC" => {
            Some(BuiltinCodeset::Iso8859_6)
        }
        b"ISO-8859-7" | b"ISO8859-7" | b"ISO_8859-7" | b"ISO88597" | b"GREEK" | b"GREEK8" => {
            Some(BuiltinCodeset::Iso8859_7)
        }
        b"ISO-8859-8" | b"ISO8859-8" | b"ISO_8859-8" | b"ISO88598" | b"HEBREW" => {
            Some(BuiltinCodeset::Iso8859_8)
        }
        b"ISO-8859-9" | b"ISO8859-9" | b"ISO_8859-9" | b"ISO88599" | b"LATIN5" | b"L5" => {
            Some(BuiltinCodeset::Iso8859_9)
        }
        b"ISO-8859-10" | b"ISO8859-10" | b"ISO_8859-10" | b"ISO885910" | b"LATIN6" | b"L6" => {
            Some(BuiltinCodeset::Iso8859_10)
        }
        b"ISO-8859-11" | b"ISO8859-11" | b"ISO_8859-11" | b"ISO885911" | b"TIS-620"
        | b"TIS620" => Some(BuiltinCodeset::Iso8859_11),
        b"ISO-8859-13" | b"ISO8859-13" | b"ISO_8859-13" | b"ISO885913" | b"LATIN7" | b"L7" => {
            Some(BuiltinCodeset::Iso8859_13)
        }
        b"ISO-8859-14" | b"ISO8859-14" | b"ISO_8859-14" | b"ISO885914" | b"LATIN8" | b"L8" => {
            Some(BuiltinCodeset::Iso8859_14)
        }
        b"ISO-8859-15" | b"ISO8859-15" | b"ISO_8859-15" | b"ISO885915" | b"LATIN9" | b"L9" => {
            Some(BuiltinCodeset::Iso8859_15)
        }
        b"ISO-8859-16" | b"ISO8859-16" | b"ISO_8859-16" | b"ISO885916" | b"LATIN10" | b"L10" => {
            Some(BuiltinCodeset::Iso8859_16)
        }
        b"CP1252" | b"WINDOWS-1252" | b"WINDOWS1252" | b"MS-ANSI" => {
            Some(BuiltinCodeset::Cp1252)
        }
        b"UTF-16" | b"UTF16" => Some(BuiltinCodeset::Utf16),
        b"UTF-16BE" | b"UTF16BE" => Some(BuiltinCodeset::Utf16Be),
        b"UTF-16LE" | b"UTF16LE" => Some(BuiltinCodeset::Utf16Le),
        b"UTF-32" | b"UTF32" | b"UCS-4" | b"UCS4" => Some(BuiltinCodeset::Utf32),
        b"UTF-32BE" | b"UTF32BE" | b"UCS-4BE" | b"UCS4BE" => Some(BuiltinCodeset::Utf32Be),
        b"UTF-32LE" | b"UTF32LE" | b"UCS-4LE" | b"UCS4LE" => Some(BuiltinCodeset::Utf32Le),
        _ => None,
    }
}

fn single_byte_table(cs: BuiltinCodeset) -> Option<&'static [u16; 96]> {
    match cs {
        BuiltinCodeset::Iso8859_2 => Some(&ISO8859_2_HIGH),
        BuiltinCodeset::Iso8859_3 => Some(&ISO8859_3_HIGH),
        BuiltinCodeset::Iso8859_4 => Some(&ISO8859_4_HIGH),
        BuiltinCodeset::Iso8859_5 => Some(&ISO8859_5_HIGH),
        BuiltinCodeset::Iso8859_6 => Some(&ISO8859_6_HIGH),
        BuiltinCodeset::Iso8859_7 => Some(&ISO8859_7_HIGH),
        BuiltinCodeset::Iso8859_8 => Some(&ISO8859_8_HIGH),
        BuiltinCodeset::Iso8859_9 => Some(&ISO8859_9_HIGH),
        BuiltinCodeset::Iso8859_10 => Some(&ISO8859_10_HIGH),
        BuiltinCodeset::Iso8859_11 => Some(&ISO8859_11_HIGH),
        BuiltinCodeset::Iso8859_13 => Some(&ISO8859_13_HIGH),
        BuiltinCodeset::Iso8859_14 => Some(&ISO8859_14_HIGH),
        BuiltinCodeset::Iso8859_15 => Some(&ISO8859_15_HIGH),
        BuiltinCodeset::Iso8859_16 => Some(&ISO8859_16_HIGH),
        _ => None,
    }
}

fn decode_single_byte(cs: BuiltinCodeset, b: u8) -> Option<u32> {
    match cs {
        BuiltinCodeset::Ascii => (b < 0x80).then_some(b as u32),
        BuiltinCodeset::Iso8859_1 => Some(b as u32),
        BuiltinCodeset::Cp1252 => {
            if b < 0x80 || b >= 0xa0 {
                Some(b as u32)
            } else {
                let u = CP1252_80_9F[(b - 0x80) as usize];
                if u == 0 { None } else { Some(u as u32) }
            }
        }
        _ => {
            if b < 0xa0 {
                Some(b as u32)
            } else {
                let tbl = single_byte_table(cs)?;
                let u = tbl[(b - 0xa0) as usize];
                if u == 0 { None } else { Some(u as u32) }
            }
        }
    }
}

fn encode_single_byte(cs: BuiltinCodeset, cp: u32) -> Option<u8> {
    match cs {
        BuiltinCodeset::Ascii => (cp < 0x80).then_some(cp as u8),
        BuiltinCodeset::Iso8859_1 => (cp <= 0xff).then_some(cp as u8),
        BuiltinCodeset::Cp1252 => {
            if cp < 0x80 || (0xa0..=0xff).contains(&cp) {
                return Some(cp as u8);
            }
            for (i, &u) in CP1252_80_9F.iter().enumerate() {
                if u as u32 == cp && u != 0 {
                    return Some((0x80 + i) as u8);
                }
            }
            None
        }
        _ => {
            if cp < 0xa0 {
                return Some(cp as u8);
            }
            let tbl = single_byte_table(cs)?;
            for (i, &u) in tbl.iter().enumerate() {
                if u as u32 == cp && u != 0 {
                    return Some((0xa0 + i) as u8);
                }
            }
            None
        }
    }
}

fn decode_to_codepoints(
    cs: BuiltinCodeset,
    input: &[u8],
    skip_invalid: bool,
) -> (Vec<u32>, Option<usize>) {
    let mut cps = Vec::with_capacity(input.len());
    let mut first_err: Option<usize> = None;

    match cs {
        BuiltinCodeset::Utf8 => {
            let mut i = 0usize;
            while i < input.len() {
                let b0 = input[i];
                if b0 < 0x80 {
                    cps.push(b0 as u32);
                    i += 1;
                } else if (0xc2..=0xdf).contains(&b0) {
                    if i + 1 < input.len() && (input[i + 1] & 0xc0) == 0x80 {
                        let cp = (((b0 & 0x1f) as u32) << 6) | ((input[i + 1] & 0x3f) as u32);
                        cps.push(cp);
                        i += 2;
                    } else {
                        if first_err.is_none() {
                            first_err = Some(i);
                        }
                        if !skip_invalid {
                            return (cps, first_err);
                        }
                        i += 1;
                    }
                } else if (0xe0..=0xef).contains(&b0) {
                    if i + 2 < input.len()
                        && (input[i + 1] & 0xc0) == 0x80
                        && (input[i + 2] & 0xc0) == 0x80
                    {
                        let cp = (((b0 & 0x0f) as u32) << 12)
                            | (((input[i + 1] & 0x3f) as u32) << 6)
                            | ((input[i + 2] & 0x3f) as u32);
                        if cp >= 0x800 && !(0xd800..=0xdfff).contains(&cp) {
                            cps.push(cp);
                            i += 3;
                        } else {
                            if first_err.is_none() {
                                first_err = Some(i);
                            }
                            if !skip_invalid {
                                return (cps, first_err);
                            }
                            i += 1;
                        }
                    } else {
                        if first_err.is_none() {
                            first_err = Some(i);
                        }
                        if !skip_invalid {
                            return (cps, first_err);
                        }
                        i += 1;
                    }
                } else if (0xf0..=0xf4).contains(&b0) {
                    if i + 3 < input.len()
                        && (input[i + 1] & 0xc0) == 0x80
                        && (input[i + 2] & 0xc0) == 0x80
                        && (input[i + 3] & 0xc0) == 0x80
                    {
                        let cp = (((b0 & 0x07) as u32) << 18)
                            | (((input[i + 1] & 0x3f) as u32) << 12)
                            | (((input[i + 2] & 0x3f) as u32) << 6)
                            | ((input[i + 3] & 0x3f) as u32);
                        if (0x10000..=0x10ffff).contains(&cp) {
                            cps.push(cp);
                            i += 4;
                        } else {
                            if first_err.is_none() {
                                first_err = Some(i);
                            }
                            if !skip_invalid {
                                return (cps, first_err);
                            }
                            i += 1;
                        }
                    } else {
                        if first_err.is_none() {
                            first_err = Some(i);
                        }
                        if !skip_invalid {
                            return (cps, first_err);
                        }
                        i += 1;
                    }
                } else {
                    if first_err.is_none() {
                        first_err = Some(i);
                    }
                    if !skip_invalid {
                        return (cps, first_err);
                    }
                    i += 1;
                }
            }
        }
        BuiltinCodeset::Utf16 | BuiltinCodeset::Utf16Be | BuiltinCodeset::Utf16Le => {
            let (le, start) = if cs == BuiltinCodeset::Utf16 {
                if input.starts_with(&[0xff, 0xfe]) {
                    (true, 2)
                } else if input.starts_with(&[0xfe, 0xff]) {
                    (false, 2)
                } else {
                    (false, 0)
                }
            } else {
                (cs == BuiltinCodeset::Utf16Le, 0)
            };
            let mut i = start;
            while i + 1 < input.len() {
                let u = if le {
                    u16::from_le_bytes([input[i], input[i + 1]])
                } else {
                    u16::from_be_bytes([input[i], input[i + 1]])
                };
                if (0xd800..=0xdbff).contains(&u) {
                    if i + 3 < input.len() {
                        let u2 = if le {
                            u16::from_le_bytes([input[i + 2], input[i + 3]])
                        } else {
                            u16::from_be_bytes([input[i + 2], input[i + 3]])
                        };
                        if (0xdc00..=0xdfff).contains(&u2) {
                            let cp = 0x10000 + ((((u - 0xd800) as u32) << 10) | ((u2 - 0xdc00) as u32));
                            cps.push(cp);
                            i += 4;
                            continue;
                        }
                    }
                    if first_err.is_none() {
                        first_err = Some(i);
                    }
                    if !skip_invalid {
                        return (cps, first_err);
                    }
                    i += 2;
                } else if (0xdc00..=0xdfff).contains(&u) {
                    if first_err.is_none() {
                        first_err = Some(i);
                    }
                    if !skip_invalid {
                        return (cps, first_err);
                    }
                    i += 2;
                } else {
                    cps.push(u as u32);
                    i += 2;
                }
            }
            if i < input.len() && first_err.is_none() {
                first_err = Some(i);
            }
        }
        BuiltinCodeset::Utf32 | BuiltinCodeset::Utf32Be | BuiltinCodeset::Utf32Le => {
            let (le, start) = if cs == BuiltinCodeset::Utf32 {
                if input.starts_with(&[0xff, 0xfe, 0x00, 0x00]) {
                    (true, 4)
                } else if input.starts_with(&[0x00, 0x00, 0xfe, 0xff]) {
                    (false, 4)
                } else {
                    (false, 0)
                }
            } else {
                (cs == BuiltinCodeset::Utf32Le, 0)
            };
            let mut i = start;
            while i + 3 < input.len() {
                let cp = if le {
                    u32::from_le_bytes([input[i], input[i + 1], input[i + 2], input[i + 3]])
                } else {
                    u32::from_be_bytes([input[i], input[i + 1], input[i + 2], input[i + 3]])
                };
                if cp <= 0x10ffff && !(0xd800..=0xdfff).contains(&cp) {
                    cps.push(cp);
                } else {
                    if first_err.is_none() {
                        first_err = Some(i);
                    }
                    if !skip_invalid {
                        return (cps, first_err);
                    }
                }
                i += 4;
            }
            if i < input.len() && first_err.is_none() {
                first_err = Some(i);
            }
        }
        _ => {
            for (i, &b) in input.iter().enumerate() {
                if let Some(cp) = decode_single_byte(cs, b) {
                    cps.push(cp);
                } else {
                    if first_err.is_none() {
                        first_err = Some(i);
                    }
                    if !skip_invalid {
                        return (cps, first_err);
                    }
                }
            }
        }
    }

    (cps, first_err)
}

fn encode_from_codepoints(
    cs: BuiltinCodeset,
    cps: &[u32],
    skip_unmapped: bool,
) -> (Vec<u8>, Option<usize>) {
    let mut out = Vec::with_capacity(cps.len() * 2);
    let mut first_err: Option<usize> = None;

    match cs {
        BuiltinCodeset::Utf8 => {
            let mut buf = [0u8; 4];
            for (idx, &cp) in cps.iter().enumerate() {
                if let Some(ch) = char::from_u32(cp) {
                    let s = ch.encode_utf8(&mut buf);
                    out.extend_from_slice(s.as_bytes());
                } else {
                    if first_err.is_none() {
                        first_err = Some(idx);
                    }
                    if !skip_unmapped {
                        return (out, first_err);
                    }
                }
            }
        }
        BuiltinCodeset::Utf16 | BuiltinCodeset::Utf16Be | BuiltinCodeset::Utf16Le => {
            let le = match cs {
                BuiltinCodeset::Utf16Le => true,
                BuiltinCodeset::Utf16 => {
                    out.extend_from_slice(&[0xff, 0xfe]);
                    true
                }
                _ => false,
            };
            let push_u16 = |out: &mut Vec<u8>, u: u16| {
                let bytes = if le { u.to_le_bytes() } else { u.to_be_bytes() };
                out.extend_from_slice(&bytes);
            };
            for (idx, &cp) in cps.iter().enumerate() {
                if cp <= 0xffff && !(0xd800..=0xdfff).contains(&cp) {
                    push_u16(&mut out, cp as u16);
                } else if (0x10000..=0x10ffff).contains(&cp) {
                    let adj = cp - 0x10000;
                    push_u16(&mut out, (0xd800 + (adj >> 10)) as u16);
                    push_u16(&mut out, (0xdc00 + (adj & 0x3ff)) as u16);
                } else {
                    if first_err.is_none() {
                        first_err = Some(idx);
                    }
                    if !skip_unmapped {
                        return (out, first_err);
                    }
                }
            }
        }
        BuiltinCodeset::Utf32 | BuiltinCodeset::Utf32Be | BuiltinCodeset::Utf32Le => {
            let le = match cs {
                BuiltinCodeset::Utf32Le => true,
                BuiltinCodeset::Utf32 => {
                    out.extend_from_slice(&[0xff, 0xfe, 0x00, 0x00]);
                    true
                }
                _ => false,
            };
            for &cp in cps {
                let bytes = if le { cp.to_le_bytes() } else { cp.to_be_bytes() };
                out.extend_from_slice(&bytes);
            }
        }
        _ => {
            for (idx, &cp) in cps.iter().enumerate() {
                if let Some(b) = encode_single_byte(cs, cp) {
                    out.push(b);
                } else {
                    if first_err.is_none() {
                        first_err = Some(idx);
                    }
                    if !skip_unmapped {
                        return (out, first_err);
                    }
                }
            }
        }
    }

    (out, first_err)
}

#[derive(Default)]
struct CharmapTable {
    code_set_name: Option<Vec<u8>>,
    sym_to_bytes: BTreeMap<Vec<u8>, Vec<u8>>,
    bytes_to_sym: BTreeMap<Vec<u8>, Vec<u8>>,
}

fn parse_charmap_encoding(tok: &[u8], esc: u8) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < tok.len() {
        if tok[i] != esc {
            return None;
        }
        i += 1;
        if i >= tok.len() {
            return None;
        }
        match tok[i] {
            b'x' | b'X' => {
                i += 1;
                if i + 2 > tok.len() {
                    return None;
                }
                let hi = (tok[i] as char).to_digit(16)?;
                let lo = (tok[i + 1] as char).to_digit(16)?;
                out.push(((hi << 4) | lo) as u8);
                i += 2;
            }
            b'd' | b'D' => {
                i += 1;
                let start = i;
                while i < tok.len() && tok[i].is_ascii_digit() && i - start < 3 {
                    i += 1;
                }
                let v = parse_u64_ascii(&tok[start..i])?;
                if v > 255 {
                    return None;
                }
                out.push(v as u8);
            }
            b'0'..=b'7' => {
                let start = i;
                while i < tok.len() && (b'0'..=b'7').contains(&tok[i]) && i - start < 3 {
                    i += 1;
                }
                let v = parse_octal_u32(&tok[start..i])?;
                if v > 255 {
                    return None;
                }
                out.push(v as u8);
            }
            _ => return None,
        }
    }
    if out.is_empty() { None } else { Some(out) }
}

fn parse_charmap(data: &[u8]) -> Result<CharmapTable, &'static str> {
    let mut table = CharmapTable::default();
    let mut comment = b'#';
    let mut esc = b'\\';
    let mut in_charmap = false;
    let mut saw_end = false;

    for raw_line in data.split(|&b| b == b'\n') {
        let mut line = raw_line;
        if line.ends_with(b"\r") {
            line = &line[..line.len() - 1];
        }
        let trimmed = trim_ascii_ws(line);
        if trimmed.is_empty() || trimmed[0] == comment {
            continue;
        }
        if !in_charmap {
            if trimmed == b"CHARMAP" {
                in_charmap = true;
                continue;
            }
            if let Some(rest) = trimmed.strip_prefix(b"<code_set_name>") {
                table.code_set_name = Some(trim_ascii_ws(rest).to_vec());
            } else if let Some(rest) = trimmed.strip_prefix(b"<comment_char>") {
                let v = trim_ascii_ws(rest);
                if !v.is_empty() {
                    comment = v[0];
                }
            } else if let Some(rest) = trimmed.strip_prefix(b"<escape_char>") {
                let v = trim_ascii_ws(rest);
                if !v.is_empty() {
                    esc = v[0];
                }
            }
            continue;
        }

        if trimmed == b"END CHARMAP" {
            saw_end = true;
            break;
        }

        if trimmed.starts_with(b"<") {
            if let Some(gt) = trimmed.iter().position(|&b| b == b'>') {
                let sym = &trimmed[..=gt];
                let rest = trim_ascii_ws(&trimmed[gt + 1..]);
                let enc_tok = rest
                    .split(|&b| b == b' ' || b == b'\t')
                    .find(|s| !s.is_empty())
                    .unwrap_or(&[]);
                if let Some(bytes) = parse_charmap_encoding(enc_tok, esc) {
                    table.bytes_to_sym.entry(bytes.clone()).or_insert_with(|| sym.to_vec());
                    table.sym_to_bytes.insert(sym.to_vec(), bytes);
                }
            }
        }
    }

    if !in_charmap || !saw_end {
        return Err("invalid charmap file");
    }
    Ok(table)
}

fn trim_ascii_ws(mut s: &[u8]) -> &[u8] {
    while let Some(&b) = s.first() {
        if b == b' ' || b == b'\t' || b == b'\r' {
            s = &s[1..];
        } else {
            break;
        }
    }
    while let Some(&b) = s.last() {
        if b == b' ' || b == b'\t' || b == b'\r' {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

fn default_codeset_from_env(sys: &dyn Sys) -> BuiltinCodeset {
    let raw = sys
        .env_var(b"LC_ALL")
        .filter(|v| !v.is_empty())
        .or_else(|| sys.env_var(b"LC_CTYPE").filter(|v| !v.is_empty()))
        .or_else(|| sys.env_var(b"LANG").filter(|v| !v.is_empty()));
    if let Some(loc) = raw {
        if let Some(dot) = loc.iter().position(|&b| b == b'.') {
            let after = &loc[dot + 1..];
            let cs_part = after
                .split(|&b| b == b'@')
                .next()
                .unwrap_or(after);
            if let Some(cs) = lookup_builtin_codeset(cs_part) {
                return cs;
            }
        }
        if loc == b"C" || loc == b"POSIX" {
            return BuiltinCodeset::Ascii;
        }
    }
    match current_locale(sys) {
        LocaleKind::Utf8 => BuiltinCodeset::Utf8,
        LocaleKind::Iso88591 => BuiltinCodeset::Iso8859_1,
        _ => BuiltinCodeset::Utf8,
    }
}

enum IconvEncoding {
    Builtin(BuiltinCodeset),
    Charmap(CharmapTable),
}

fn resolve_iconv_encoding(
    spec: Option<&[u8]>,
    sys: &dyn Sys,
) -> Result<IconvEncoding, String> {
    let Some(raw) = spec else {
        return Ok(IconvEncoding::Builtin(default_codeset_from_env(sys)));
    };
    if raw.contains(&b'/') {
        let data = sys
            .read_file(raw)
            .map_err(|e| format!("cannot read charmap '{}': errno {e}", String::from_utf8_lossy(raw)))?;
        let table = parse_charmap(&data).map_err(|e| String::from(e))?;
        return Ok(IconvEncoding::Charmap(table));
    }
    match lookup_builtin_codeset(raw) {
        Some(cs) => Ok(IconvEncoding::Builtin(cs)),
        None => Err(format!(
            "conversion from/to '{}' is not supported",
            String::from_utf8_lossy(raw)
        )),
    }
}

fn convert_via_charmaps(
    from: &CharmapTable,
    to: &CharmapTable,
    input: &[u8],
    omit_invalid: bool,
) -> (Vec<u8>, Option<usize>) {
    let mut out = Vec::new();
    let mut first_err: Option<usize> = None;
    let max_len = from
        .bytes_to_sym
        .keys()
        .map(|k| k.len())
        .max()
        .unwrap_or(1);
    let mut i = 0usize;
    while i < input.len() {
        let mut matched = None;
        let try_max = max_len.min(input.len() - i);
        for len in (1..=try_max).rev() {
            if let Some(sym) = from.bytes_to_sym.get(&input[i..i + len]) {
                matched = Some((len, sym));
                break;
            }
        }
        match matched {
            Some((len, sym)) => {
                if let Some(dst) = to.sym_to_bytes.get(sym) {
                    out.extend_from_slice(dst);
                } else {
                    if first_err.is_none() {
                        first_err = Some(i);
                    }
                    if !omit_invalid {
                        return (out, first_err);
                    }
                }
                i += len;
            }
            None => {
                if first_err.is_none() {
                    first_err = Some(i);
                }
                if !omit_invalid {
                    return (out, first_err);
                }
                i += 1;
            }
        }
    }
    (out, first_err)
}

const ICONV_LIST: &[u8] = b"\
ANSI_X3.4-1968//
ASCII//
CP1252//
ISO-8859-1//
ISO-8859-2//
ISO-8859-3//
ISO-8859-4//
ISO-8859-5//
ISO-8859-6//
ISO-8859-7//
ISO-8859-8//
ISO-8859-9//
ISO-8859-10//
ISO-8859-11//
ISO-8859-13//
ISO-8859-14//
ISO-8859-15//
ISO-8859-16//
LATIN1//
US-ASCII//
UTF-8//
UTF-16//
UTF-16BE//
UTF-16LE//
UTF-32//
UTF-32BE//
UTF-32LE//
WINDOWS-1252//
";

pub fn run_iconv(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut omit_invalid = false;
    let mut silent = false;
    let mut list_codesets = false;
    let mut from_spec: Option<&[u8]> = None;
    let mut to_spec: Option<&[u8]> = None;

    let mut idx = 0usize;
    while idx < args.len() {
        let arg = args[idx];
        if arg == b"--" {
            idx += 1;
            break;
        }
        if !arg.starts_with(b"-") || arg == b"-" {
            break;
        }
        let mut j = 1usize;
        while j < arg.len() {
            match arg[j] {
                b'c' => omit_invalid = true,
                b's' => silent = true,
                b'l' => list_codesets = true,
                b'f' => {
                    let Some(val) = take_opt_arg(args, &mut idx, arg, j, b'f', program_name, sys)
                    else {
                        return 1;
                    };
                    from_spec = Some(val);
                    break;
                }
                b't' => {
                    let Some(val) = take_opt_arg(args, &mut idx, arg, j, b't', program_name, sys)
                    else {
                        return 1;
                    };
                    to_spec = Some(val);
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
        idx += 1;
    }

    if list_codesets {
        if let Err(rc) = write_stdout_checked(sys, program_name, ICONV_LIST, 1) {
            return rc;
        }
        return 0;
    }

    let from_enc = match resolve_iconv_encoding(from_spec, sys) {
        Ok(e) => e,
        Err(msg) => {
            emit_diag(sys, program_name, None, msg.as_bytes());
            return 1;
        }
    };
    let to_enc = match resolve_iconv_encoding(to_spec, sys) {
        Ok(e) => e,
        Err(msg) => {
            emit_diag(sys, program_name, None, msg.as_bytes());
            return 1;
        }
    };

    let files = &args[idx..];
    let mut exit_code = 0i32;

    let process_bytes = |data: &[u8], sys: &mut dyn Sys| -> i32 {
        let (out, err_pos) = match (&from_enc, &to_enc) {
            (IconvEncoding::Builtin(f), IconvEncoding::Builtin(t)) => {
                let (cps, dec_err) = decode_to_codepoints(*f, data, omit_invalid);
                if dec_err.is_some() && !omit_invalid {
                    (Vec::new(), dec_err)
                } else {
                    let (encoded, enc_err) = encode_from_codepoints(*t, &cps, omit_invalid);
                    (encoded, dec_err.or(enc_err))
                }
            }
            (IconvEncoding::Charmap(f), IconvEncoding::Charmap(t)) => {
                convert_via_charmaps(f, t, data, omit_invalid)
            }
            _ => {
                emit_diag(
                    sys,
                    program_name,
                    None,
                    b"cannot mix builtin codeset and charmap path",
                );
                return 1;
            }
        };

        if !out.is_empty() {
            if let Err(rc) = write_stdout_checked(sys, program_name, &out, 1) {
                return rc;
            }
        }
        if let Some(pos) = err_pos {
            if !omit_invalid {
                if !silent {
                    let msg = format!("illegal input sequence at position {pos}");
                    emit_diag(sys, program_name, None, msg.as_bytes());
                }
                return 1;
            }
        }
        0
    };

    if files.is_empty() {
        match read_all_stdin(sys) {
            Ok(data) => {
                let rc = process_bytes(&data, sys);
                if rc != 0 {
                    exit_code = rc;
                }
            }
            Err(e) => {
                emit_diag(sys, program_name, Some(e), b"stdin");
                return 1;
            }
        }
    } else {
        for &path in files {
            match read_input_or_stdin(path, sys) {
                Ok(data) => {
                    let rc = process_bytes(&data, sys);
                    if rc != 0 {
                        exit_code = rc;
                    }
                }
                Err(e) => {
                    emit_diag(sys, program_name, Some(e), path);
                    exit_code = 1;
                }
            }
        }
    }

    finish_stdout(sys, program_name, exit_code, 1)
}

// ---------------------------------------------------------------------------
// 7. locale — get locale-specific information
// ---------------------------------------------------------------------------

fn shell_quote_locale_val(val: &[u8]) -> Vec<u8> {
    let needs_quote = val.iter().any(|&b| {
        !(b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.' || b == b'@' || b == b'/')
    });
    if !needs_quote {
        return val.to_vec();
    }
    let mut out = Vec::with_capacity(val.len() + 2);
    out.push(b'\'');
    for &b in val {
        if b == b'\'' {
            out.extend_from_slice(b"'\\''");
        } else {
            out.push(b);
        }
    }
    out.push(b'\'');
    out
}

fn effective_charmap_name(sys: &dyn Sys) -> &'static [u8] {
    match default_codeset_from_env(sys) {
        BuiltinCodeset::Ascii => b"ANSI_X3.4-1968",
        BuiltinCodeset::Iso8859_1 => b"ISO-8859-1",
        BuiltinCodeset::Iso8859_15 => b"ISO-8859-15",
        BuiltinCodeset::Cp1252 => b"CP1252",
        _ => b"UTF-8",
    }
}

enum LocaleKeywordVal {
    Str(Vec<u8>),
    List(Vec<Vec<u8>>),
    Int(i32),
}

struct LocaleKeywordEntry {
    category: &'static [u8],
    name: &'static [u8],
    value: LocaleKeywordVal,
}

fn build_locale_entries(sys: &dyn Sys) -> Vec<LocaleKeywordEntry> {
    let dec_pt = vec![locale_decimal_point(sys)];
    let charmap = effective_charmap_name(sys).to_vec();
    vec![
        LocaleKeywordEntry {
            category: b"LC_CTYPE",
            name: b"charmap",
            value: LocaleKeywordVal::Str(charmap),
        },
        LocaleKeywordEntry {
            category: b"LC_CTYPE",
            name: b"ctype-class-names",
            value: LocaleKeywordVal::List(vec![
                b"upper".to_vec(),
                b"lower".to_vec(),
                b"alpha".to_vec(),
                b"digit".to_vec(),
                b"xdigit".to_vec(),
                b"space".to_vec(),
                b"print".to_vec(),
                b"graph".to_vec(),
                b"blank".to_vec(),
                b"cntrl".to_vec(),
                b"punct".to_vec(),
                b"alnum".to_vec(),
            ]),
        },
        LocaleKeywordEntry {
            category: b"LC_NUMERIC",
            name: b"decimal_point",
            value: LocaleKeywordVal::Str(dec_pt),
        },
        LocaleKeywordEntry {
            category: b"LC_NUMERIC",
            name: b"thousands_sep",
            value: LocaleKeywordVal::Str(Vec::new()),
        },
        LocaleKeywordEntry {
            category: b"LC_NUMERIC",
            name: b"grouping",
            value: LocaleKeywordVal::Int(-1),
        },
        LocaleKeywordEntry {
            category: b"LC_TIME",
            name: b"abday",
            value: LocaleKeywordVal::List(
                [b"Sun".as_slice(), b"Mon", b"Tue", b"Wed", b"Thu", b"Fri", b"Sat"]
                    .iter()
                    .map(|s| s.to_vec())
                    .collect(),
            ),
        },
        LocaleKeywordEntry {
            category: b"LC_TIME",
            name: b"day",
            value: LocaleKeywordVal::List(
                [
                    b"Sunday".as_slice(),
                    b"Monday",
                    b"Tuesday",
                    b"Wednesday",
                    b"Thursday",
                    b"Friday",
                    b"Saturday",
                ]
                .iter()
                .map(|s| s.to_vec())
                .collect(),
            ),
        },
        LocaleKeywordEntry {
            category: b"LC_TIME",
            name: b"abmon",
            value: LocaleKeywordVal::List(
                [
                    b"Jan".as_slice(),
                    b"Feb",
                    b"Mar",
                    b"Apr",
                    b"May",
                    b"Jun",
                    b"Jul",
                    b"Aug",
                    b"Sep",
                    b"Oct",
                    b"Nov",
                    b"Dec",
                ]
                .iter()
                .map(|s| s.to_vec())
                .collect(),
            ),
        },
        LocaleKeywordEntry {
            category: b"LC_TIME",
            name: b"mon",
            value: LocaleKeywordVal::List(
                [
                    b"January".as_slice(),
                    b"February",
                    b"March",
                    b"April",
                    b"May",
                    b"June",
                    b"July",
                    b"August",
                    b"September",
                    b"October",
                    b"November",
                    b"December",
                ]
                .iter()
                .map(|s| s.to_vec())
                .collect(),
            ),
        },
        LocaleKeywordEntry {
            category: b"LC_TIME",
            name: b"d_t_fmt",
            value: LocaleKeywordVal::Str(b"%a %b %e %H:%M:%S %Y".to_vec()),
        },
        LocaleKeywordEntry {
            category: b"LC_TIME",
            name: b"d_fmt",
            value: LocaleKeywordVal::Str(b"%m/%d/%y".to_vec()),
        },
        LocaleKeywordEntry {
            category: b"LC_TIME",
            name: b"t_fmt",
            value: LocaleKeywordVal::Str(b"%H:%M:%S".to_vec()),
        },
        LocaleKeywordEntry {
            category: b"LC_TIME",
            name: b"am_pm",
            value: LocaleKeywordVal::List(vec![b"AM".to_vec(), b"PM".to_vec()]),
        },
        LocaleKeywordEntry {
            category: b"LC_TIME",
            name: b"t_fmt_ampm",
            value: LocaleKeywordVal::Str(b"%I:%M:%S %p".to_vec()),
        },
        LocaleKeywordEntry {
            category: b"LC_MONETARY",
            name: b"int_curr_symbol",
            value: LocaleKeywordVal::Str(Vec::new()),
        },
        LocaleKeywordEntry {
            category: b"LC_MONETARY",
            name: b"currency_symbol",
            value: LocaleKeywordVal::Str(Vec::new()),
        },
        LocaleKeywordEntry {
            category: b"LC_MONETARY",
            name: b"mon_decimal_point",
            value: LocaleKeywordVal::Str(Vec::new()),
        },
        LocaleKeywordEntry {
            category: b"LC_MONETARY",
            name: b"mon_thousands_sep",
            value: LocaleKeywordVal::Str(Vec::new()),
        },
        LocaleKeywordEntry {
            category: b"LC_MONETARY",
            name: b"mon_grouping",
            value: LocaleKeywordVal::Int(-1),
        },
        LocaleKeywordEntry {
            category: b"LC_MONETARY",
            name: b"positive_sign",
            value: LocaleKeywordVal::Str(Vec::new()),
        },
        LocaleKeywordEntry {
            category: b"LC_MONETARY",
            name: b"negative_sign",
            value: LocaleKeywordVal::Str(Vec::new()),
        },
        LocaleKeywordEntry {
            category: b"LC_MONETARY",
            name: b"int_frac_digits",
            value: LocaleKeywordVal::Int(-1),
        },
        LocaleKeywordEntry {
            category: b"LC_MONETARY",
            name: b"frac_digits",
            value: LocaleKeywordVal::Int(-1),
        },
        LocaleKeywordEntry {
            category: b"LC_MONETARY",
            name: b"p_cs_precedes",
            value: LocaleKeywordVal::Int(-1),
        },
        LocaleKeywordEntry {
            category: b"LC_MONETARY",
            name: b"p_sep_by_space",
            value: LocaleKeywordVal::Int(-1),
        },
        LocaleKeywordEntry {
            category: b"LC_MONETARY",
            name: b"n_cs_precedes",
            value: LocaleKeywordVal::Int(-1),
        },
        LocaleKeywordEntry {
            category: b"LC_MONETARY",
            name: b"n_sep_by_space",
            value: LocaleKeywordVal::Int(-1),
        },
        LocaleKeywordEntry {
            category: b"LC_MONETARY",
            name: b"p_sign_posn",
            value: LocaleKeywordVal::Int(-1),
        },
        LocaleKeywordEntry {
            category: b"LC_MONETARY",
            name: b"n_sign_posn",
            value: LocaleKeywordVal::Int(-1),
        },
        LocaleKeywordEntry {
            category: b"LC_MESSAGES",
            name: b"yesexpr",
            value: LocaleKeywordVal::Str(b"^[yY]".to_vec()),
        },
        LocaleKeywordEntry {
            category: b"LC_MESSAGES",
            name: b"noexpr",
            value: LocaleKeywordVal::Str(b"^[nN]".to_vec()),
        },
        LocaleKeywordEntry {
            category: b"LC_MESSAGES",
            name: b"yesstr",
            value: LocaleKeywordVal::Str(b"yes".to_vec()),
        },
        LocaleKeywordEntry {
            category: b"LC_MESSAGES",
            name: b"nostr",
            value: LocaleKeywordVal::Str(b"no".to_vec()),
        },
        LocaleKeywordEntry {
            category: b"LC_COLLATE",
            name: b"collate-n-rules",
            value: LocaleKeywordVal::Int(0),
        },
        LocaleKeywordEntry {
            category: b"LC_COLLATE",
            name: b"collate-codeset",
            value: LocaleKeywordVal::Str(effective_charmap_name(sys).to_vec()),
        },
    ]
}

fn push_escaped_keyword_str(out: &mut Vec<u8>, bytes: &[u8]) {
    for &b in bytes {
        if b == b';' || b == b'\\' || b == b'"' {
            out.push(b'\\');
            out.push(b);
        } else {
            out.push(b);
        }
    }
}

fn format_keyword_entry(entry: &LocaleKeywordEntry, show_key: bool, out: &mut Vec<u8>) {
    if show_key {
        out.extend_from_slice(entry.name);
        out.push(b'=');
        match &entry.value {
            LocaleKeywordVal::Str(s) => {
                out.push(b'"');
                push_escaped_keyword_str(out, s);
                out.push(b'"');
            }
            LocaleKeywordVal::List(items) => {
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(b';');
                    }
                    out.push(b'"');
                    push_escaped_keyword_str(out, item);
                    out.push(b'"');
                }
            }
            LocaleKeywordVal::Int(n) => {
                out.extend_from_slice(format!("{n}").as_bytes());
            }
        }
        out.push(b'\n');
    } else {
        match &entry.value {
            LocaleKeywordVal::Str(s) => {
                out.extend_from_slice(s);
                out.push(b'\n');
            }
            LocaleKeywordVal::List(items) => {
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(b';');
                    }
                    out.extend_from_slice(item);
                }
                out.push(b'\n');
            }
            LocaleKeywordVal::Int(n) => {
                out.extend_from_slice(format!("{n}\n").as_bytes());
            }
        }
    }
}

pub fn run_locale(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut all_locales = false;
    let mut show_cat = false;
    let mut show_key = false;
    let mut all_charmaps = false;

    let mut idx = 0usize;
    while idx < args.len() {
        let arg = args[idx];
        if arg == b"--" {
            idx += 1;
            break;
        }
        if !arg.starts_with(b"-") || arg == b"-" {
            break;
        }
        for &ch in &arg[1..] {
            match ch {
                b'a' => all_locales = true,
                b'c' => show_cat = true,
                b'k' => show_key = true,
                b'm' => all_charmaps = true,
                other => {
                    let msg = format!("invalid option -- '{}'", other as char);
                    emit_diag(sys, program_name, None, msg.as_bytes());
                    return 1;
                }
            }
        }
        idx += 1;
    }

    if all_locales && all_charmaps {
        emit_diag(sys, program_name, None, b"-a and -m are mutually exclusive");
        return 1;
    }

    let mut out = Vec::new();
    if all_locales {
        out.extend_from_slice(b"C\nC.UTF-8\nPOSIX\n");
        if let Err(rc) = write_stdout_checked(sys, program_name, &out, 1) {
            return rc;
        }
        return 0;
    }
    if all_charmaps {
        out.extend_from_slice(
            b"ANSI_X3.4-1968\nCP1252\nISO-8859-1\nISO-8859-2\nISO-8859-15\nUTF-8\n",
        );
        if let Err(rc) = write_stdout_checked(sys, program_name, &out, 1) {
            return rc;
        }
        return 0;
    }

    let operands = &args[idx..];
    if operands.is_empty() {
        let lang_val = sys.env_var(b"LANG").unwrap_or_default();
        let lc_all = sys.env_var(b"LC_ALL").unwrap_or_default();
        let implied: Vec<u8> = if !lc_all.is_empty() {
            lc_all.clone()
        } else if !lang_val.is_empty() {
            lang_val.clone()
        } else {
            b"POSIX".to_vec()
        };

        out.extend_from_slice(b"LANG=");
        if !lang_val.is_empty() {
            out.extend_from_slice(&shell_quote_locale_val(&lang_val));
        }
        out.push(b'\n');

        let cats: &[&[u8]] = &[
            b"LC_CTYPE",
            b"LC_NUMERIC",
            b"LC_TIME",
            b"LC_COLLATE",
            b"LC_MONETARY",
            b"LC_MESSAGES",
        ];
        for &cat in cats {
            out.extend_from_slice(cat);
            out.push(b'=');
            let explicit = sys.env_var(cat).unwrap_or_default();
            if lc_all.is_empty() && !explicit.is_empty() {
                out.extend_from_slice(&shell_quote_locale_val(&explicit));
            } else {
                out.push(b'"');
                for &b in &implied {
                    if matches!(b, b'"' | b'\\' | b'$' | b'`') {
                        out.push(b'\\');
                    }
                    out.push(b);
                }
                out.push(b'"');
            }
            out.push(b'\n');
        }

        out.extend_from_slice(b"LC_ALL=");
        if !lc_all.is_empty() {
            out.extend_from_slice(&shell_quote_locale_val(&lc_all));
        }
        out.push(b'\n');

        if let Err(rc) = write_stdout_checked(sys, program_name, &out, 1) {
            return rc;
        }
        return 0;
    }

    let entries = build_locale_entries(sys);
    let mut last_cat: Option<&[u8]> = None;

    for &name in operands {
        let cat_matches: Vec<&LocaleKeywordEntry> = entries
            .iter()
            .filter(|e| e.category == name)
            .collect();
        if !cat_matches.is_empty() {
            if show_cat && last_cat != Some(name) {
                out.extend_from_slice(name);
                out.push(b'\n');
                last_cat = Some(name);
            }
            for e in cat_matches {
                format_keyword_entry(e, show_key, &mut out);
            }
            continue;
        }

        if let Some(entry) = entries.iter().find(|e| e.name == name) {
            if show_cat && last_cat != Some(entry.category) {
                out.extend_from_slice(entry.category);
                out.push(b'\n');
                last_cat = Some(entry.category);
            }
            format_keyword_entry(entry, show_key, &mut out);
            continue;
        }

        let mut msg = Vec::from(&b"unknown keyword or category: "[..]);
        msg.extend_from_slice(name);
        emit_diag(sys, program_name, None, &msg);
        return 1;
    }

    if let Err(rc) = write_stdout_checked(sys, program_name, &out, 1) {
        return rc;
    }
    0
}

// ---------------------------------------------------------------------------
// 8. localedef — define locale environment
// ---------------------------------------------------------------------------

const LOCALE_CATEGORIES: &[&[u8]] = &[
    b"LC_CTYPE",
    b"LC_COLLATE",
    b"LC_TIME",
    b"LC_NUMERIC",
    b"LC_MONETARY",
    b"LC_MESSAGES",
    b"LC_PAPER",
    b"LC_NAME",
    b"LC_ADDRESS",
    b"LC_TELEPHONE",
    b"LC_MEASUREMENT",
    b"LC_IDENTIFICATION",
];

fn extract_symbolic_refs(line: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < line.len() {
        if line[i] == b'<' {
            if let Some(end) = line[i + 1..].iter().position(|&b| b == b'>') {
                out.push(&line[i..=i + 1 + end]);
                i = i + 2 + end;
                continue;
            }
        }
        i += 1;
    }
    out
}

fn is_unicode_pos_symbol(sym: &[u8]) -> bool {
    if sym.len() < 4 || !sym.starts_with(b"<U") || !sym.ends_with(b">") {
        return false;
    }
    let hex = &sym[2..sym.len() - 1];
    (4..=8).contains(&hex.len()) && hex.iter().all(|b| b.is_ascii_hexdigit())
}

pub fn run_localedef(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut force_warnings = false;
    let mut charmap_arg: Option<&[u8]> = None;
    let mut input_arg: Option<&[u8]> = None;
    let mut codeset_arg: Option<&[u8]> = None;

    let mut idx = 0usize;
    while idx < args.len() {
        let arg = args[idx];
        if arg == b"--" {
            idx += 1;
            break;
        }
        if !arg.starts_with(b"-") || arg == b"-" {
            break;
        }
        let mut j = 1usize;
        while j < arg.len() {
            match arg[j] {
                b'c' => force_warnings = true,
                b'f' => {
                    let Some(val) = take_opt_arg(args, &mut idx, arg, j, b'f', program_name, sys)
                    else {
                        return 4;
                    };
                    charmap_arg = Some(val);
                    break;
                }
                b'i' => {
                    let Some(val) = take_opt_arg(args, &mut idx, arg, j, b'i', program_name, sys)
                    else {
                        return 4;
                    };
                    input_arg = Some(val);
                    break;
                }
                b'u' => {
                    let Some(val) = take_opt_arg(args, &mut idx, arg, j, b'u', program_name, sys)
                    else {
                        return 4;
                    };
                    codeset_arg = Some(val);
                    break;
                }
                other => {
                    let msg = format!("invalid option -- '{}'", other as char);
                    emit_diag(sys, program_name, None, msg.as_bytes());
                    return 4;
                }
            }
            j += 1;
        }
        idx += 1;
    }

    let operands = &args[idx..];
    if operands.is_empty() {
        emit_diag(sys, program_name, None, b"missing locale name");
        return 4;
    }
    if operands.len() > 1 {
        emit_diag(sys, program_name, None, b"extra operand");
        return 4;
    }
    let locale_name = operands[0];

    let mut charmap: Option<CharmapTable> = None;
    let mut resolved_codeset = codeset_arg.unwrap_or(b"UTF-8").to_vec();

    if let Some(cm_spec) = charmap_arg {
        if cm_spec.contains(&b'/') || sys.stat(cm_spec, true).is_ok() {
            let cm_data = match sys.read_file(cm_spec) {
                Ok(d) => d,
                Err(e) => {
                    emit_diag(sys, program_name, Some(e), cm_spec);
                    return 4;
                }
            };
            match parse_charmap(&cm_data) {
                Ok(tbl) => {
                    if let Some(ref csn) = tbl.code_set_name {
                        if codeset_arg.is_none() {
                            resolved_codeset = csn.clone();
                        }
                    }
                    charmap = Some(tbl);
                }
                Err(e) => {
                    emit_diag(sys, program_name, None, e.as_bytes());
                    return 4;
                }
            }
        } else if lookup_builtin_codeset(cm_spec).is_some() {
            if codeset_arg.is_none() {
                resolved_codeset = cm_spec.to_vec();
            }
        } else {
            let mut msg = Vec::from(&b"character map not found: "[..]);
            msg.extend_from_slice(cm_spec);
            emit_diag(sys, program_name, None, &msg);
            return 2;
        }
    }

    if let Some(cs_req) = codeset_arg {
        if lookup_builtin_codeset(cs_req).is_none() {
            let mut msg = Vec::from(&b"unsupported codeset: "[..]);
            msg.extend_from_slice(cs_req);
            emit_diag(sys, program_name, None, &msg);
            return 2;
        }
    }

    let source_data = match input_arg {
        Some(path) if path != b"-" => match sys.read_file(path) {
            Ok(d) => d,
            Err(e) => {
                emit_diag(sys, program_name, Some(e), path);
                return 4;
            }
        },
        _ => match read_all_stdin(sys) {
            Ok(d) => d,
            Err(e) => {
                emit_diag(sys, program_name, Some(e), b"stdin");
                return 4;
            }
        },
    };

    let mut comment = b'#';
    let mut current_cat: Option<Vec<u8>> = None;
    let mut processed_cats: Vec<(Vec<u8>, usize)> = Vec::new();
    let mut current_lines = 0usize;
    let mut warnings = 0usize;
    let mut errors = 0usize;

    for raw_line in source_data.split(|&b| b == b'\n') {
        let mut line = raw_line;
        if line.ends_with(b"\r") {
            line = &line[..line.len() - 1];
        }
        let trimmed = trim_ascii_ws(line);
        if trimmed.is_empty() || trimmed[0] == comment {
            continue;
        }

        if let Some(rest) = trimmed.strip_prefix(b"comment_char") {
            let v = trim_ascii_ws(rest);
            if !v.is_empty() {
                comment = v[0];
            }
            continue;
        }
        if trimmed.starts_with(b"escape_char") {
            continue;
        }

        if let Some(ref active) = current_cat {
            if let Some(end_rest) = trimmed.strip_prefix(b"END") {
                let end_name = trim_ascii_ws(end_rest);
                if end_name == active.as_slice() {
                    processed_cats.push((active.clone(), current_lines));
                    current_cat = None;
                    current_lines = 0;
                    continue;
                } else {
                    emit_diag(sys, program_name, None, b"mismatched END statement");
                    errors += 1;
                    break;
                }
            }
            current_lines += 1;

            if let Some(ref tbl) = charmap {
                for sym in extract_symbolic_refs(trimmed) {
                    if !is_unicode_pos_symbol(sym) && !tbl.sym_to_bytes.contains_key(sym) {
                        let mut msg = Vec::from(&b"unknown symbolic character name: "[..]);
                        msg.extend_from_slice(sym);
                        emit_diag(sys, program_name, None, &msg);
                        if active == b"LC_CTYPE" || active == b"LC_COLLATE" {
                            warnings += 1;
                        } else {
                            errors += 1;
                        }
                    }
                }
            }
        } else if LOCALE_CATEGORIES.contains(&trimmed) {
            current_cat = Some(trimmed.to_vec());
            current_lines = 0;
        } else {
            let mut msg = Vec::from(&b"syntax error outside category: "[..]);
            msg.extend_from_slice(trimmed);
            emit_diag(sys, program_name, None, &msg);
            errors += 1;
        }
    }

    if current_cat.is_some() {
        emit_diag(sys, program_name, None, b"unterminated locale category");
        errors += 1;
    }

    if errors > 0 || (warnings > 0 && !force_warnings) {
        return 4;
    }

    let out_path: Vec<u8> = if locale_name.contains(&b'/') {
        locale_name.to_vec()
    } else if let Some(locpath) = sys.env_var(b"LOCPATH").filter(|v| !v.is_empty()) {
        let mut p = locpath;
        if !p.ends_with(b"/") {
            p.push(b'/');
        }
        p.extend_from_slice(locale_name);
        p
    } else {
        let mut p = b"/usr/lib/locale/".to_vec();
        p.extend_from_slice(locale_name);
        p
    };

    let mut metadata = Vec::new();
    metadata.extend_from_slice(b"RUSTBOX_LOCALE_V1\nLOCALE=");
    metadata.extend_from_slice(locale_name);
    metadata.extend_from_slice(b"\nCODESET=");
    metadata.extend_from_slice(&resolved_codeset);
    metadata.push(b'\n');
    for (cat, count) in &processed_cats {
        metadata.extend_from_slice(b"CATEGORY=");
        metadata.extend_from_slice(cat);
        metadata.extend_from_slice(format!(" ({count} statements)\n").as_bytes());
    }

    if let Err(e) = write_all_file_mode(sys, &out_path, &metadata, 0o644, false) {
        emit_diag(sys, program_name, Some(e), &out_path);
        return 4;
    }

    if warnings > 0 { 1 } else { 0 }
}

// ---------------------------------------------------------------------------
// 9. time — time a simple command
// ---------------------------------------------------------------------------

fn read_child_cpu_ticks(sys: &dyn Sys) -> (u64, u64) {
    let Ok(data) = sys.read_file(b"/proc/self/stat") else {
        return (0, 0);
    };
    let Some(rparen) = data.iter().rposition(|&b| b == b')') else {
        return (0, 0);
    };
    let after = &data[rparen + 1..];
    let mut fields = after
        .split(|&b| b == b' ' || b == b'\t' || b == b'\n' || b == b'\r')
        .filter(|s| !s.is_empty());
    // After ')': 0=state .. 13=cutime, 14=cstime
    let cutime = fields.nth(13).and_then(parse_u64_ascii).unwrap_or(0);
    let cstime = fields.next().and_then(parse_u64_ascii).unwrap_or(0);
    (cutime, cstime)
}

fn format_centis_locale(centis: u64, dec_pt: u8) -> Vec<u8> {
    let secs = centis / 100;
    let frac = centis % 100;
    let mut s = format!("{secs}.{frac:02}").into_bytes();
    if dec_pt != b'.' {
        for b in &mut s {
            if *b == b'.' {
                *b = dec_pt;
            }
        }
    }
    s
}

pub fn run_time(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut _posix_fmt = false;
    let mut idx = 0usize;

    while idx < args.len() {
        let arg = args[idx];
        if arg == b"--" {
            idx += 1;
            break;
        }
        if !arg.starts_with(b"-") || arg == b"-" {
            break;
        }
        for &ch in &arg[1..] {
            if ch == b'p' {
                _posix_fmt = true;
            } else {
                let msg = format!("invalid option -- '{}'", ch as char);
                emit_diag(sys, program_name, None, msg.as_bytes());
                return 1;
            }
        }
        idx += 1;
    }

    let cmd_args = &args[idx..];
    if cmd_args.is_empty() {
        emit_diag(sys, program_name, None, b"missing utility operand");
        return 1;
    }

    let utility = cmd_args[0];
    let start_ts = sys.clock_gettime_id(1).unwrap_or((0, 0));
    let (cutime_before, cstime_before) = read_child_cpu_ticks(sys);

    let child_rc = match sys.fork_exec_stdio(utility, cmd_args, None, None, false, false, None) {
        Ok((rc, _, _)) => rc,
        Err(errno) => {
            emit_diag(sys, program_name, Some(errno), utility);
            if errno == 2 { 127 } else { 126 }
        }
    };

    let end_ts = sys.clock_gettime_id(1).unwrap_or(start_ts);
    let (cutime_after, cstime_after) = read_child_cpu_ticks(sys);

    let elapsed_ns = ((end_ts.0 as i128 - start_ts.0 as i128) * 1_000_000_000i128
        + (end_ts.1 as i128 - start_ts.1 as i128))
        .max(0) as u128;
    let real_cs = ((elapsed_ns + 5_000_000) / 10_000_000) as u64;
    let user_cs = cutime_after.saturating_sub(cutime_before);
    let sys_cs = cstime_after.saturating_sub(cstime_before);

    let dec_pt = locale_decimal_point(sys);
    let mut timing = Vec::new();
    timing.extend_from_slice(b"real ");
    timing.extend_from_slice(&format_centis_locale(real_cs, dec_pt));
    timing.extend_from_slice(b"\nuser ");
    timing.extend_from_slice(&format_centis_locale(user_cs, dec_pt));
    timing.extend_from_slice(b"\nsys ");
    timing.extend_from_slice(&format_centis_locale(sys_cs, dec_pt));
    timing.push(b'\n');
    emit_stderr(sys, &timing);

    child_rc
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::BTreeMap;
    use rustbox_sys::mock::MockSys;
    use rustbox_sys::{
        BlkZoneInfo, FileKind, FileStat, FloppyParam, NetlinkRoute, RtcDateTime, RtcWkalm,
        SchedUclampAttr, StatFsInfo, SyncMode, SyncStep, TermiosState, TimeoutOutcome, UtsName,
        WatchdogDevInfo,
    };

    struct TestSys {
        inner: MockSys,
        fds: BTreeMap<i32, Vec<u8>>,
        fd_paths: BTreeMap<i32, Vec<u8>>,
        next_fd: i32,
        monotonic_calls: Vec<(i64, i64)>,
        mono_idx: usize,
        exec_result: Option<Result<(i32, Vec<u8>, Vec<u8>), i32>>,
        exec_hook: Option<fn(&mut TestSys)>,
        last_exec: Option<(Vec<u8>, Vec<Vec<u8>>)>,
    }

    impl Default for TestSys {
        fn default() -> Self {
            Self {
                inner: MockSys::default(),
                fds: BTreeMap::new(),
                fd_paths: BTreeMap::new(),
                next_fd: 10,
                monotonic_calls: Vec::new(),
                mono_idx: 0,
                exec_result: None,
                exec_hook: None,
                last_exec: None,
            }
        }
    }

    impl Sys for TestSys {
        fn write_stdout(&mut self, data: &[u8]) -> Result<(), i32> {
            self.inner.write_stdout(data)
        }
        fn write_stderr(&mut self, data: &[u8]) -> Result<(), i32> {
            self.inner.write_stderr(data)
        }
        fn flush_stdout(&mut self) -> Result<(), i32> {
            self.inner.flush_stdout()
        }
        fn is_tty(&self, fd: i32) -> bool {
            self.inner.is_tty(fd)
        }
        fn tty_name(&self, fd: i32) -> Result<Vec<u8>, i32> {
            self.inner.tty_name(fd)
        }
        fn link(&mut self, oldpath: &[u8], newpath: &[u8]) -> Result<(), i32> {
            self.inner.link(oldpath, newpath)
        }
        fn unlink(&mut self, path: &[u8]) -> Result<(), i32> {
            self.inner.files.remove(path);
            self.inner.unlink(path)
        }
        fn read_file(&self, path: &[u8]) -> Result<Vec<u8>, i32> {
            self.inner.read_file(path)
        }
        fn geteuid(&self) -> u32 {
            self.inner.geteuid()
        }
        fn env_vars(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
            self.inner.env_vars()
        }
        fn env_var(&self, name: &[u8]) -> Option<Vec<u8>> {
            self.inner.env_var(name)
        }
        fn uname(&self) -> Result<UtsName, i32> {
            self.inner.uname()
        }
        fn sethostname(&mut self, name: &[u8]) -> Result<(), i32> {
            self.inner.sethostname(name)
        }
        fn get_niceness(&self) -> Result<i32, i32> {
            self.inner.get_niceness()
        }
        fn set_niceness(&mut self, niceval: i32) -> Result<(), i32> {
            self.inner.set_niceness(niceval)
        }
        fn execvp(&mut self, file: &[u8], argv: &[&[u8]]) -> i32 {
            self.inner.execvp(file, argv)
        }
        fn nproc(&self, all: bool) -> usize {
            self.inner.nproc(all)
        }
        fn readlink(&self, path: &[u8]) -> Result<Vec<u8>, i32> {
            self.inner.readlink(path)
        }
        fn lstat_kind(&self, path: &[u8]) -> Result<FileKind, i32> {
            self.inner.lstat_kind(path)
        }
        fn getcwd(&self) -> Result<Vec<u8>, i32> {
            self.inner.getcwd()
        }
        fn nanosleep(&self, secs: u64, nsecs: u32) -> Result<(), i32> {
            self.inner.nanosleep(secs, nsecs)
        }
        fn sync_all(&mut self) {
            self.inner.sync_all()
        }
        fn sync_file(&mut self, path: &[u8], mode: SyncMode) -> Result<(), (SyncStep, i32)> {
            self.inner.sync_file(path, mode)
        }
        fn clock_realtime_sec(&self) -> Result<i64, i32> {
            self.inner.clock_realtime_sec()
        }
        fn process_exists(&self, pid: i32) -> bool {
            self.inner.process_exists(pid)
        }
        fn get_umask(&mut self) -> u32 {
            self.inner.get_umask()
        }
        fn mkfifo(&mut self, path: &[u8], mode: u32) -> Result<(), i32> {
            self.inner.mkfifo(path, mode)
        }
        fn mknod(&mut self, path: &[u8], kind_and_mode: u32, dev: u64) -> Result<(), i32> {
            self.inner.mknod(path, kind_and_mode, dev)
        }
        fn lchmod(&mut self, path: &[u8], mode: u32) -> Result<(), i32> {
            self.inner.lchmod(path, mode)
        }
        fn read_stdin(&mut self, buf: &mut [u8]) -> Result<usize, i32> {
            self.inner.read_stdin(buf)
        }
        fn stat(&self, path: &[u8], follow_symlinks: bool) -> Result<FileStat, i32> {
            self.inner.stat(path, follow_symlinks)
        }
        fn statfs_namelen(&self, path: &[u8]) -> Result<usize, i32> {
            self.inner.statfs_namelen(path)
        }
        fn getuid(&self) -> u32 {
            self.inner.getuid()
        }
        fn getgid(&self) -> u32 {
            self.inner.getgid()
        }
        fn getegid(&self) -> u32 {
            self.inner.getegid()
        }
        fn getgroups(&self) -> Result<Vec<u32>, i32> {
            self.inner.getgroups()
        }
        fn getrandom(&mut self, buf: &mut [u8]) -> Result<(), i32> {
            self.inner.getrandom(buf)
        }
        fn create_file_excl(&mut self, path: &[u8], mode: u32) -> Result<(), i32> {
            self.inner.create_file_excl(path, mode)
        }
        fn mkdir(&mut self, path: &[u8], mode: u32) -> Result<(), i32> {
            self.inner.mkdir(path, mode)
        }
        fn rmdir(&mut self, path: &[u8]) -> Result<(), i32> {
            self.inner.rmdir(path)
        }
        fn open_truncate_target(&mut self, path: &[u8], no_create: bool) -> Result<i32, i32> {
            self.inner.open_truncate_target(path, no_create)
        }
        fn fstat_fd(&self, fd: i32) -> Result<FileStat, i32> {
            self.inner.fstat_fd(fd)
        }
        fn lseek_end(&self, fd: i32) -> Result<i64, i32> {
            self.inner.lseek_end(fd)
        }
        fn ftruncate_fd(&mut self, fd: i32, size: i64) -> Result<(), i32> {
            self.inner.ftruncate_fd(fd, size)
        }
        fn close_fd(&mut self, fd: i32) -> Result<(), i32> {
            if let (Some(path), Some(data)) = (self.fd_paths.remove(&fd), self.fds.remove(&fd)) {
                self.inner.files.insert(path, data);
            }
            Ok(())
        }
        fn execvp_with_env(
            &mut self,
            file: &[u8],
            argv: &[&[u8]],
            env_overrides: &[(&[u8], &[u8])],
        ) -> i32 {
            self.inner.execvp_with_env(file, argv, env_overrides)
        }
        fn kill_signal(&mut self, pid: i32, sig: i32) -> Result<(), i32> {
            self.inner.kill_signal(pid, sig)
        }
        fn ignore_signal(&mut self, sig: i32) {
            self.inner.ignore_signal(sig)
        }
        fn open_file_read(&mut self, path: &[u8]) -> Result<i32, i32> {
            self.inner.open_file_read(path)
        }
        fn read_fd(&mut self, fd: i32, buf: &mut [u8]) -> Result<usize, i32> {
            self.inner.read_fd(fd, buf)
        }
        fn open_write_target(&mut self, path: &[u8], append: bool) -> Result<i32, i32> {
            self.inner.open_write_target(path, append)
        }
        fn write_fd(&mut self, fd: i32, data: &[u8]) -> Result<(), i32> {
            let Some(buf) = self.fds.get_mut(&fd) else {
                return Err(9);
            };
            buf.extend_from_slice(data);
            Ok(())
        }
        fn utimensat_path(
            &mut self,
            fd: Option<i32>,
            path: Option<&[u8]>,
            times: Option<[(i64, i64); 2]>,
            no_deref: bool,
        ) -> Result<(), i32> {
            self.inner.utimensat_path(fd, path, times, no_deref)
        }
        fn clock_realtime_timespec(&self) -> Result<(i64, i64), i32> {
            self.inner.clock_realtime_timespec()
        }
        fn clock_boottime_timespec(&self) -> Result<(i64, i64), i32> {
            self.inner.clock_boottime_timespec()
        }
        fn chroot_dir(&mut self, path: &[u8]) -> Result<(), i32> {
            self.inner.chroot_dir(path)
        }
        fn chdir(&mut self, path: &[u8]) -> Result<(), i32> {
            self.inner.chdir(path)
        }
        fn setuid(&mut self, uid: u32) -> Result<(), i32> {
            self.inner.setuid(uid)
        }
        fn setgid(&mut self, gid: u32) -> Result<(), i32> {
            self.inner.setgid(gid)
        }
        fn setgroups(&mut self, gids: &[u32]) -> Result<(), i32> {
            self.inner.setgroups(gids)
        }
        fn lseek_cur(&self, fd: i32) -> Result<i64, i32> {
            self.inner.lseek_cur(fd)
        }
        fn lseek_set(&self, fd: i32, offset: i64) -> Result<i64, i32> {
            self.inner.lseek_set(fd, offset)
        }
        fn stdout_is_append(&self) -> bool {
            self.inner.stdout_is_append()
        }
        fn run_with_timeout(
            &mut self,
            command: &[u8],
            argv: &[&[u8]],
            timeout: Option<(u64, u32)>,
            kill_after: Option<(u64, u32)>,
            term_signal: i32,
            foreground: bool,
            verbose_term_msg: Option<&[u8]>,
            verbose_kill_msg: Option<&[u8]>,
        ) -> TimeoutOutcome {
            self.inner.run_with_timeout(
                command,
                argv,
                timeout,
                kill_after,
                term_signal,
                foreground,
                verbose_term_msg,
                verbose_kill_msg,
            )
        }
        fn linkat_follow(
            &mut self,
            oldpath: &[u8],
            newpath: &[u8],
            follow_symlinks: bool,
        ) -> Result<(), i32> {
            self.inner.linkat_follow(oldpath, newpath, follow_symlinks)
        }
        fn symlink(&mut self, target: &[u8], linkpath: &[u8]) -> Result<(), i32> {
            self.inner.symlink(target, linkpath)
        }
        fn rename_noreplace(
            &mut self,
            oldpath: &[u8],
            newpath: &[u8],
            noreplace: bool,
        ) -> Result<(), i32> {
            self.inner.rename_noreplace(oldpath, newpath, noreplace)
        }
        fn euidaccess(&self, path: &[u8], mode: u32) -> Result<(), i32> {
            self.inner.euidaccess(path, mode)
        }
        fn read_dir(&self, path: &[u8]) -> Result<Vec<(Vec<u8>, u8)>, i32> {
            self.inner.read_dir(path)
        }
        fn open_shred_write(&mut self, path: &[u8], force: bool) -> Result<i32, i32> {
            self.inner.open_shred_write(path, force)
        }
        fn open_dir_readonly(&mut self, path: &[u8]) -> Result<i32, i32> {
            self.inner.open_dir_readonly(path)
        }
        fn fsync_fd(&mut self, fd: i32, data_only: bool) -> Result<(), i32> {
            self.inner.fsync_fd(fd, data_only)
        }
        fn statfs_info(&self, path: &[u8]) -> Result<StatFsInfo, i32> {
            self.inner.statfs_info(path)
        }
        fn chmod_path(&mut self, path: &[u8], mode: u32) -> Result<(), i32> {
            self.inner.chmod_path(path, mode)
        }
        fn open_dd_output(
            &mut self,
            path: &[u8],
            creat: bool,
            excl: bool,
            trunc: bool,
            append: bool,
        ) -> Result<i32, i32> {
            self.inner.open_dd_output(path, creat, excl, trunc, append)
        }
        fn run_filter_pipe(&mut self, shell_cmd: &[u8], file_env: &[u8], input: &[u8]) -> Result<i32, i32> {
            self.inner.run_filter_pipe(shell_cmd, file_env, input)
        }
        fn chown_path(
            &mut self,
            path: &[u8],
            uid: Option<u32>,
            gid: Option<u32>,
            deref: bool,
        ) -> Result<(), i32> {
            self.inner.chown_path(path, uid, gid, deref)
        }
        fn open_nohup_out(&mut self, path: &[u8]) -> Result<i32, i32> {
            self.inner.open_nohup_out(path)
        }
        fn dup2_fd(&mut self, oldfd: i32, newfd: i32) -> Result<(), i32> {
            self.inner.dup2_fd(oldfd, newfd)
        }
        fn cpu_avx_support(&self) -> (bool, bool) {
            self.inner.cpu_avx_support()
        }
        fn rename_exchange(&mut self, oldpath: &[u8], newpath: &[u8]) -> Result<(), i32> {
            self.inner.rename_exchange(oldpath, newpath)
        }
        fn open_create_mode(
            &mut self,
            path: &[u8],
            mode: u32,
            trunc: bool,
            excl: bool,
        ) -> Result<i32, i32> {
            let _ = self.inner.open_create_mode(path, mode, trunc, excl)?;
            let fd = self.next_fd;
            self.next_fd += 1;
            self.fds.insert(fd, Vec::new());
            self.fd_paths.insert(fd, path.to_vec());
            Ok(fd)
        }
        fn execvp_env_full(
            &mut self,
            file: &[u8],
            argv: &[&[u8]],
            env_exact: &[(&[u8], &[u8])],
            default_sigs: &[i32],
            ignore_sigs: &[i32],
            block_sigs: &[i32],
        ) -> i32 {
            self.inner.execvp_env_full(
                file,
                argv,
                env_exact,
                default_sigs,
                ignore_sigs,
                block_sigs,
            )
        }
        fn tcgetattr_fd(&self, fd: i32) -> Result<TermiosState, i32> {
            self.inner.tcgetattr_fd(fd)
        }
        fn tcsetattr_fd(&mut self, fd: i32, drain: bool, state: &TermiosState) -> Result<(), i32> {
            self.inner.tcsetattr_fd(fd, drain, state)
        }
        fn tiocgwinsz_fd(&self, fd: i32) -> Result<(u16, u16), i32> {
            self.inner.tiocgwinsz_fd(fd)
        }
        fn tiocswinsz_fd(&mut self, fd: i32, rows: u16, cols: u16) -> Result<(), i32> {
            self.inner.tiocswinsz_fd(fd, rows, cols)
        }
        fn fadvise_fd(&mut self, fd: i32, offset: i64, len: i64, advice: i32) -> Result<(), i32> {
            self.inner.fadvise_fd(fd, offset, len, advice)
        }
        fn reboot_cad(&mut self, hard: bool) -> Result<(), i32> {
            self.inner.reboot_cad(hard)
        }
        fn setpgid_self(&mut self, foreground: bool) -> Result<(), (&'static [u8], i32)> {
            self.inner.setpgid_self(foreground)
        }
        fn setsid_exec(
            &mut self,
            force_fork: bool,
            wait_child: bool,
            ctty: bool,
            file: &[u8],
            argv: &[&[u8]],
        ) -> Result<i32, (&'static [u8], i32)> {
            self.inner.setsid_exec(force_fork, wait_child, ctty, file, argv)
        }
        fn open_file_rdwr(&mut self, path: &[u8]) -> Result<i32, i32> {
            self.inner.open_file_rdwr(path)
        }
        fn pread_fd(&mut self, fd: i32, buf: &mut [u8], offset: i64) -> Result<usize, i32> {
            self.inner.pread_fd(fd, buf, offset)
        }
        fn fchmod_fd(&mut self, fd: i32, mode: u32) -> Result<(), i32> {
            self.inner.fchmod_fd(fd, mode)
        }
        fn pivot_root_paths(&mut self, new_root: &[u8], put_old: &[u8]) -> Result<(), i32> {
            self.inner.pivot_root_paths(new_root, put_old)
        }
        fn blkpg_part(
            &mut self,
            fd: i32,
            op: i32,
            pno: i32,
            start_bytes: i64,
            length_bytes: i64,
        ) -> Result<(), i32> {
            self.inner.blkpg_part(fd, op, pno, start_bytes, length_bytes)
        }
        fn fsfreeze_fd(&mut self, fd: i32, freeze: bool) -> Result<(), i32> {
            self.inner.fsfreeze_fd(fd, freeze)
        }
        fn getpriority_who(&self, which: i32, who: u32) -> Result<i32, i32> {
            self.inner.getpriority_who(which, who)
        }
        fn setpriority_who(&mut self, which: i32, who: u32, prio: i32) -> Result<(), i32> {
            self.inner.setpriority_who(which, who, prio)
        }
        fn ioprio_get(&self, which: i32, who: i32) -> Result<i32, i32> {
            self.inner.ioprio_get(which, who)
        }
        fn ioprio_set(&mut self, which: i32, who: i32, ioprio: i32) -> Result<(), i32> {
            self.inner.ioprio_set(which, who, ioprio)
        }
        fn copy_file_range_fd(
            &mut self,
            fd_in: i32,
            off_in: &mut i64,
            fd_out: i32,
            off_out: &mut i64,
            len: usize,
        ) -> Result<usize, i32> {
            self.inner.copy_file_range_fd(fd_in, off_in, fd_out, off_out, len)
        }
        fn mount_move(&mut self, src: &[u8], target: &[u8]) -> Result<(), i32> {
            self.inner.mount_move(src, target)
        }
        fn umount_flags(&mut self, target: &[u8], flags: i32) -> Result<(), i32> {
            self.inner.umount_flags(target, flags)
        }
        fn cleanup_old_root_if_initramfs(&mut self, cfd: i32) -> Result<(), i32> {
            self.inner.cleanup_old_root_if_initramfs(cfd)
        }
        fn execv_direct(&mut self, file: &[u8], argv: &[&[u8]]) -> i32 {
            self.inner.execv_direct(file, argv)
        }
        fn access_exec(&self, path: &[u8]) -> Result<(), i32> {
            self.inner.access_exec(path)
        }
        fn raw_ioctl(
            &mut self,
            fd: i32,
            set: bool,
            raw_minor: i32,
            block_major: u64,
            block_minor: u64,
        ) -> Result<(u64, u64), i32> {
            self.inner.raw_ioctl(fd, set, raw_minor, block_major, block_minor)
        }
        fn floppy_get_prm(&self, fd: i32) -> Result<FloppyParam, i32> {
            self.inner.floppy_get_prm(fd)
        }
        fn floppy_format_beg_end(&mut self, fd: i32, begin: bool) -> Result<(), i32> {
            self.inner.floppy_format_beg_end(fd, begin)
        }
        fn floppy_format_track(&mut self, fd: i32, head: u32, track: u32) -> Result<(), i32> {
            self.inner.floppy_format_track(fd, head, track)
        }
        fn getpid(&self) -> i32 {
            self.inner.getpid()
        }
        fn sched_getaffinity_bytes(&self, pid: i32, mask: &mut [u8]) -> Result<usize, i32> {
            self.inner.sched_getaffinity_bytes(pid, mask)
        }
        fn sched_setaffinity_bytes(&mut self, pid: i32, mask: &[u8]) -> Result<(), i32> {
            self.inner.sched_setaffinity_bytes(pid, mask)
        }
        fn sched_getattr_pid(&self, pid: i32) -> Result<SchedUclampAttr, i32> {
            self.inner.sched_getattr_pid(pid)
        }
        fn sched_setattr_pid(&mut self, pid: i32, attr: &SchedUclampAttr) -> Result<(), i32> {
            self.inner.sched_setattr_pid(pid, attr)
        }
        fn pidfd_open_pid(&self, pid: i32) -> Result<i32, i32> {
            self.inner.pidfd_open_pid(pid)
        }
        fn fstatfs_type(&self, fd: i32) -> Result<u64, i32> {
            self.inner.fstatfs_type(fd)
        }
        fn pidfd_ns_ioctl(&self, pidfd: i32, cmd: u64) -> Result<i32, i32> {
            self.inner.pidfd_ns_ioctl(pidfd, cmd)
        }
        fn timerfd_open_monotonic(
            &mut self,
            sec: i64,
            nsec: i64,
        ) -> Result<i32, (&'static [u8], i32)> {
            self.inner.timerfd_open_monotonic(sec, nsec)
        }
        fn epoll_create_cloexec(&mut self) -> Result<i32, i32> {
            self.inner.epoll_create_cloexec()
        }
        fn epoll_add_in(&mut self, epfd: i32, fd: i32, tag: u64) -> Result<(), i32> {
            self.inner.epoll_add_in(epfd, fd, tag)
        }
        fn epoll_del_fd(&mut self, epfd: i32, fd: i32) -> Result<(), i32> {
            self.inner.epoll_del_fd(epfd, fd)
        }
        fn epoll_wait_one(&mut self, epfd: i32) -> Result<u64, i32> {
            self.inner.epoll_wait_one(epfd)
        }
        fn sysv_shmget(&mut self, key: i32, size: usize, shmflg: i32) -> Result<i32, i32> {
            self.inner.sysv_shmget(key, size, shmflg)
        }
        fn sysv_msgget(&mut self, key: i32, msgflg: i32) -> Result<i32, i32> {
            self.inner.sysv_msgget(key, msgflg)
        }
        fn sysv_semget(&mut self, key: i32, nsems: i32, semflg: i32) -> Result<i32, i32> {
            self.inner.sysv_semget(key, nsems, semflg)
        }
        fn posix_mq_create(&mut self, name: &[u8], mode: u32) -> Result<(), i32> {
            self.inner.posix_mq_create(name, mode)
        }
        fn swapoff_path(&mut self, path: &[u8]) -> Result<(), i32> {
            self.inner.swapoff_path(path)
        }
        fn fcntl_pipe_getsz(&self, fd: i32) -> Result<i32, i32> {
            self.inner.fcntl_pipe_getsz(fd)
        }
        fn fcntl_pipe_setsz(&mut self, fd: i32, size: i32) -> Result<i32, i32> {
            self.inner.fcntl_pipe_setsz(fd, size)
        }
        fn ioctl_fionread(&self, fd: i32) -> Result<i32, i32> {
            self.inner.ioctl_fionread(fd)
        }
        fn open_blkdiscard_fd(&mut self, path: &[u8], force: bool) -> Result<i32, i32> {
            self.inner.open_blkdiscard_fd(path, force)
        }
        fn blkdev_geometry(&self, fd: i32) -> Result<(u64, i32), (&'static [u8], i32)> {
            self.inner.blkdev_geometry(fd)
        }
        fn blkdev_discard_range(
            &mut self,
            fd: i32,
            act: u8,
            start: u64,
            len: u64,
        ) -> Result<(), i32> {
            self.inner.blkdev_discard_range(fd, act, start, len)
        }
        fn open_tunelp_fd(&mut self, path: &[u8]) -> Result<i32, i32> {
            self.inner.open_tunelp_fd(path)
        }
        fn ioctl_int_out(&self, fd: i32, req: u64, init: i32) -> Result<(i32, i32), i32> {
            self.inner.ioctl_int_out(fd, req, init)
        }
        fn ioctl_val(&mut self, fd: i32, req: u64, val: i64) -> Result<i32, i32> {
            self.inner.ioctl_val(fd, req, val)
        }
        fn faccessat_nofollow(&self, path: &[u8]) -> Result<(), i32> {
            self.inner.faccessat_nofollow(path)
        }
        fn acquire_pwd_lock(&mut self) -> Result<i32, i32> {
            self.inner.acquire_pwd_lock()
        }
        fn run_editor_wait(
            &mut self,
            editor: &[u8],
            argv0: &[u8],
            file_arg: &[u8],
        ) -> Result<i32, i32> {
            self.inner.run_editor_wait(editor, argv0, file_arg)
        }
        fn run_pty_replay(
            &mut self,
            shell: &[u8],
            command: Option<&[u8]>,
            echo: bool,
            steps: &[(u64, u32, Vec<u8>)],
        ) -> Result<i32, (&'static [u8], i32)> {
            self.inner.run_pty_replay(shell, command, echo, steps)
        }
        fn prctl_sched_core(&mut self, cmd: i32, pid: i32, scope: i32) -> Result<u64, i32> {
            self.inner.prctl_sched_core(cmd, pid, scope)
        }
        fn open_wr_only_existing(&mut self, path: &[u8]) -> Result<i32, i32> {
            self.inner.open_wr_only_existing(path)
        }
        fn open_tty_wr_nonblock(&mut self, path: &[u8]) -> Result<i32, i32> {
            self.inner.open_tty_wr_nonblock(path)
        }
        fn read_zcat_file(&mut self, path: &[u8]) -> Result<Vec<u8>, i32> {
            self.inner.read_zcat_file(path)
        }
        fn set_stdin_nonblock(&mut self, enable: bool, restore_flags: Option<i32>) -> Result<i32, i32> {
            self.inner.set_stdin_nonblock(enable, restore_flags)
        }
        fn blkpr_ioctl(
            &mut self,
            fd: i32,
            cmd_id: u8,
            key: u64,
            oldkey: u64,
            pr_type: u32,
            flags: u32,
        ) -> Result<i32, i32> {
            self.inner.blkpr_ioctl(fd, cmd_id, key, oldkey, pr_type, flags)
        }
        fn ldattach_run(
            &mut self,
            dev: &[u8],
            ldisc: i32,
            speed: i32,
            bits: u8,
            parity: u8,
            stop: u8,
            set_iflag: u32,
            clr_iflag: u32,
            intro: Option<&[u8]>,
            pause_secs: u32,
            gsm_mtu: u32,
            debug: bool,
            prog_name: &[u8],
        ) -> Result<(), (u8, i32)> {
            self.inner.ldattach_run(
                dev, ldisc, speed, bits, parity, stop, set_iflag, clr_iflag, intro, pause_secs,
                gsm_mtu, debug, prog_name,
            )
        }
        fn open_ro_flags(&mut self, path: &[u8], nonblock: bool) -> Result<i32, i32> {
            self.inner.open_ro_flags(path, nonblock)
        }
        fn blockdev_ioctl_typed(
            &mut self,
            fd: i32,
            ioc: u64,
            kind: u8,
            init_val: i64,
            noptr: bool,
        ) -> Result<u64, i32> {
            self.inner.blockdev_ioctl_typed(fd, ioc, kind, init_val, noptr)
        }
        fn blkdev_get_size_bytes(&self, fd: i32) -> Result<u64, i32> {
            self.inner.blkdev_get_size_bytes(fd)
        }
        fn open_flock_file(&mut self, path: &[u8], mode_kind: u8) -> Result<(i32, u8), i32> {
            self.inner.open_flock_file(path, mode_kind)
        }
        fn acquire_file_lock(
            &mut self,
            fd: i32,
            use_fcntl_ofd: bool,
            op: i32,
            nonblock: bool,
            start: i64,
            len: i64,
            timeout: Option<(i64, i64)>,
        ) -> Result<(), i32> {
            self.inner
                .acquire_file_lock(fd, use_fcntl_ofd, op, nonblock, start, len, timeout)
        }
        fn fork_exec_wait_flock(
            &mut self,
            close_fd: Option<i32>,
            cmd: &[u8],
            argv: &[&[u8]],
            program_name: &[u8],
        ) -> Result<i32, i32> {
            self.inner.fork_exec_wait_flock(close_fd, cmd, argv, program_name)
        }
        fn page_size(&self) -> usize {
            self.inner.page_size()
        }
        fn open_fallocate_file(&mut self, path: &[u8], create: bool) -> Result<i32, i32> {
            self.inner.open_fallocate_file(path, create)
        }
        fn fallocate_fd(
            &mut self,
            fd: i32,
            mode: i32,
            offset: i64,
            len: i64,
            posix_mode: bool,
        ) -> Result<(), i32> {
            self.inner.fallocate_fd(fd, mode, offset, len, posix_mode)
        }
        fn lseek_whence(&self, fd: i32, offset: i64, whence: i32) -> Result<i64, i32> {
            self.inner.lseek_whence(fd, offset, whence)
        }
        fn cachestat_fd(&self, fd: i32) -> Result<[u64; 5], i32> {
            self.inner.cachestat_fd(fd)
        }
        fn mincore_resident_pages(
            &self,
            fd: i32,
            file_size: u64,
            page_size: usize,
        ) -> Result<u64, (u8, i32)> {
            self.inner.mincore_resident_pages(fd, file_size, page_size)
        }
        fn sched_get_prio_range(&self, policy: i32) -> Result<(i32, i32), i32> {
            self.inner.sched_get_prio_range(policy)
        }
        fn sched_getscheduler_pid(&self, pid: i32) -> Result<(i32, i32), (u8, i32)> {
            self.inner.sched_getscheduler_pid(pid)
        }
        fn sched_setscheduler_pid(&mut self, pid: i32, policy: i32, prio: i32) -> Result<(), i32> {
            self.inner.sched_setscheduler_pid(pid, policy, prio)
        }
        fn open_rfkill(&mut self, rdonly: bool, nonblock: bool) -> Result<i32, (u8, i32)> {
            self.inner.open_rfkill(rdonly, nonblock)
        }
        fn personality_syscall(&mut self, persona: u64) -> Result<i32, i32> {
            self.inner.personality_syscall(persona)
        }
        fn open_blkzone_dev(&mut self, path: &[u8], write: bool, excl: bool) -> Result<i32, i32> {
            self.inner.open_blkzone_dev(path, write, excl)
        }
        fn blkzone_report_ioctl(
            &self,
            fd: i32,
            sector: u64,
            nr_zones: u32,
        ) -> Result<Vec<BlkZoneInfo>, i32> {
            self.inner.blkzone_report_ioctl(fd, sector, nr_zones)
        }
        fn blkzone_range_ioctl(
            &mut self,
            fd: i32,
            op_cmd: u8,
            sector: u64,
            nr_sectors: u64,
        ) -> Result<(), i32> {
            self.inner.blkzone_range_ioctl(fd, op_cmd, sector, nr_sectors)
        }
        fn sysv_ipc_rmid(&mut self, kind: u8, id: i32) -> Result<(), i32> {
            self.inner.sysv_ipc_rmid(kind, id)
        }
        fn sysv_ipc_maxid(&self, kind: u8) -> Result<i32, i32> {
            self.inner.sysv_ipc_maxid(kind)
        }
        fn sysv_ipc_stat_id(&self, kind: u8, idx: i32) -> Result<(i32, i32), i32> {
            self.inner.sysv_ipc_stat_id(kind, idx)
        }
        fn posix_ipc_unlink(&mut self, kind: u8, name: &[u8]) -> Result<(), i32> {
            self.inner.posix_ipc_unlink(kind, name)
        }
        fn fitrim_ioctl(&mut self, fd: i32, start: u64, len: u64, minlen: u64) -> Result<u64, i32> {
            self.inner.fitrim_ioctl(fd, start, len, minlen)
        }
        fn prlimit64_call(
            &mut self,
            pid: i32,
            resource: i32,
            new_lim: Option<(u64, u64)>,
        ) -> Result<(u64, u64), i32> {
            self.inner.prlimit64_call(pid, resource, new_lim)
        }
        fn rtc_read_time(&self, fd: i32) -> Result<RtcDateTime, i32> {
            self.inner.rtc_read_time(fd)
        }
        fn rtc_wkalm_rd(&self, fd: i32) -> Result<RtcWkalm, i32> {
            self.inner.rtc_wkalm_rd(fd)
        }
        fn rtc_wkalm_set(
            &mut self,
            fd: i32,
            enabled: bool,
            dt: &RtcDateTime,
        ) -> Result<(), i32> {
            self.inner.rtc_wkalm_set(fd, enabled, dt)
        }
        fn rtc_alarm_set(
            &mut self,
            fd: i32,
            dt: &RtcDateTime,
            aie_on: bool,
        ) -> Result<(), i32> {
            self.inner.rtc_alarm_set(fd, dt, aie_on)
        }
        fn wdctl_read_info(&self, fd: i32) -> Result<WatchdogDevInfo, (&'static [u8], i32)> {
            self.inner.wdctl_read_info(fd)
        }
        fn wdctl_set_timeout(&mut self, fd: i32, timeout: i32) -> Result<i32, i32> {
            self.inner.wdctl_set_timeout(fd, timeout)
        }
        fn wdctl_set_pretimeout(&mut self, fd: i32, pretimeout: i32) -> Result<i32, i32> {
            self.inner.wdctl_set_pretimeout(fd, pretimeout)
        }
        fn wdctl_set_options(&mut self, fd: i32, flags: i32) -> Result<(), i32> {
            self.inner.wdctl_set_options(fd, flags)
        }
        fn wdctl_keepalive(&mut self, fd: i32) -> Result<(), i32> {
            self.inner.wdctl_keepalive(fd)
        }
        fn kill_sigqueue(&mut self, pid: i32, sig: i32, value: i32) -> Result<(), i32> {
            self.inner.kill_sigqueue(pid, sig, value)
        }
        fn pidfd_send_sig(&mut self, pidfd: i32, sig: i32, value: Option<i32>) -> Result<(), i32> {
            self.inner.pidfd_send_sig(pidfd, sig, value)
        }
        fn enosys_environ_addr(&self) -> u64 {
            self.inner.enosys_environ_addr()
        }
        fn enosys_exec(&mut self, bpf_insns: &[u8], file: &[u8], argv: &[&[u8]]) -> (u8, i32) {
            self.inner.enosys_exec(bpf_insns, file, argv)
        }
        fn sysv_ipc_ctl_buf(&self, kind: u8, id: i32, cmd: i32) -> Result<(i32, [u8; 256]), i32> {
            self.inner.sysv_ipc_ctl_buf(kind, id, cmd)
        }
        fn clock_gettime_id(&self, clock_id: i32) -> Result<(i64, i64), i32> {
            if clock_id == 1 && !self.monotonic_calls.is_empty() {
                let idx = self.mono_idx.min(self.monotonic_calls.len() - 1);
                return Ok(self.monotonic_calls[idx]);
            }
            self.inner.clock_gettime_id(clock_id)
        }
        fn clock_getres_id(&self, clock_id: i32) -> Result<(i64, i64), i32> {
            self.inner.clock_getres_id(clock_id)
        }
        fn unix_stream_call_uuidd(
            &mut self,
            socket_path: &[u8],
            req: &[u8],
            max_reply: usize,
        ) -> Result<Vec<u8>, (&'static [u8], i32)> {
            self.inner.unix_stream_call_uuidd(socket_path, req, max_reply)
        }
        fn tioclinux_ioctl(&mut self, fd: i32, arg: &mut [u8]) -> Result<i32, i32> {
            self.inner.tioclinux_ioctl(fd, arg)
        }
        fn klogctl_call(&mut self, syslog_type: i32, level: i32) -> Result<i32, i32> {
            self.inner.klogctl_call(syslog_type, level)
        }
        fn unix_socket_connect(&mut self, socket_path: &[u8], sock_mode: u8) -> Result<i32, i32> {
            self.inner.unix_socket_connect(socket_path, sock_mode)
        }
        fn setns_fd(&mut self, fd: i32, nstype: i32) -> Result<(), i32> {
            self.inner.setns_fd(fd, nstype)
        }
        fn fchdir_fd(&mut self, fd: i32) -> Result<(), i32> {
            self.inner.fchdir_fd(fd)
        }
        fn fork_exec_wait_ns(
            &mut self,
            file: &[u8],
            argv: &[&[u8]],
            env_exact: Option<&[(&[u8], &[u8])]>,
        ) -> Result<i32, (u8, i32)> {
            self.inner.fork_exec_wait_ns(file, argv, env_exact)
        }
        fn prctl_op(&mut self, option: i32, arg2: u64, arg3: u64, arg4: u64, arg5: u64) -> Result<i32, i32> {
            self.inner.prctl_op(option, arg2, arg3, arg4, arg5)
        }
        fn prctl_get_pdeathsig(&self) -> Result<i32, i32> {
            self.inner.prctl_get_pdeathsig()
        }
        fn getresuid_ids(&self) -> Result<(u32, u32, u32), i32> {
            self.inner.getresuid_ids()
        }
        fn getresgid_ids(&self) -> Result<(u32, u32, u32), i32> {
            self.inner.getresgid_ids()
        }
        fn setresuid_ids(&mut self, r: u32, e: u32, s: u32) -> Result<(), i32> {
            self.inner.setresuid_ids(r, e, s)
        }
        fn setresgid_ids(&mut self, r: u32, e: u32, s: u32) -> Result<(), i32> {
            self.inner.setresgid_ids(r, e, s)
        }
        fn capget_v3(&self, pid: i32) -> Result<[(u32, u32, u32); 2], i32> {
            self.inner.capget_v3(pid)
        }
        fn capset_v3(&mut self, data: [(u32, u32, u32); 2]) -> Result<(), i32> {
            self.inner.capset_v3(data)
        }
        fn mount_fs(
            &mut self,
            source: Option<&[u8]>,
            target: &[u8],
            fstype: Option<&[u8]>,
            flags: u64,
            data: Option<&[u8]>,
        ) -> Result<(), i32> {
            self.inner.mount_fs(source, target, fstype, flags, data)
        }
        fn klogctl_read_buf(&mut self, syslog_type: i32, buf: &mut [u8]) -> Result<usize, i32> {
            self.inner.klogctl_read_buf(syslog_type, buf)
        }
        fn swapon_path(&mut self, path: &[u8], swapflags: i32) -> Result<(), i32> {
            self.inner.swapon_path(path, swapflags)
        }
        fn unshare_flags(&mut self, flags: i32) -> Result<(), i32> {
            self.inner.unshare_flags(flags)
        }
        fn run_pty_script(
            &mut self,
            shell: &[u8],
            command: Option<&[u8]>,
            exec_argv: Option<&[&[u8]]>,
            echo: bool,
            out_fd: Option<i32>,
            max_bytes: Option<u64>,
            flush: bool,
        ) -> Result<(i32, bool), (&'static [u8], i32)> {
            self.inner
                .run_pty_script(shell, command, exec_argv, echo, out_fd, max_bytes, flush)
        }
        fn xattr_list(&self, path: &[u8], follow_symlinks: bool) -> Result<Vec<Vec<u8>>, i32> {
            self.inner.xattr_list(path, follow_symlinks)
        }
        fn xattr_get(&self, path: &[u8], name: &[u8], follow_symlinks: bool) -> Result<Vec<u8>, i32> {
            self.inner.xattr_get(path, name, follow_symlinks)
        }
        fn xattr_set(
            &mut self,
            path: &[u8],
            name: &[u8],
            value: &[u8],
            flags: i32,
            follow_symlinks: bool,
        ) -> Result<(), i32> {
            self.inner.xattr_set(path, name, value, flags, follow_symlinks)
        }
        fn xattr_remove(
            &mut self,
            path: &[u8],
            name: &[u8],
            follow_symlinks: bool,
        ) -> Result<(), i32> {
            self.inner.xattr_remove(path, name, follow_symlinks)
        }
        fn netlink_dump_routes(&self, family: u8) -> Result<Vec<NetlinkRoute>, i32> {
            self.inner.netlink_dump_routes(family)
        }
        fn fork_exec_capture(
            &mut self,
            file: &[u8],
            argv: &[&[u8]],
            env_overrides: &[(&[u8], &[u8])],
            capture_stdout: bool,
            suppress_stderr: bool,
        ) -> Result<(i32, Vec<u8>), i32> {
            self.inner
                .fork_exec_capture(file, argv, env_overrides, capture_stdout, suppress_stderr)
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
            self.last_exec = Some((
                file.to_vec(),
                argv.iter().map(|a| a.to_vec()).collect(),
            ));
            if let Some(hook) = self.exec_hook {
                hook(self);
            }
            if !self.monotonic_calls.is_empty() {
                self.mono_idx += 1;
            }
            self.exec_result.clone().unwrap_or(Ok((0, Vec::new(), Vec::new())))
        }
    }

    #[test]
    fn asa_carriage_control_and_multiple_files() {
        let mut sys = MockSys::default();
        sys.stdin = b"+first\n\n0double\n1page\n+over\n".to_vec();
        let rc = run_asa(b"asa", &[b"-"], &mut sys);
        assert_eq!(rc, 0);
        assert_eq!(sys.stdout, b"first\n\n\ndouble\n\x0cpage\rover\n");

        let mut sys2 = MockSys::default();
        sys2.files.insert(b"f1".to_vec(), b" line1\n".to_vec());
        sys2.files.insert(b"f2".to_vec(), b"0line2\n".to_vec());
        assert_eq!(run_asa(b"asa", &[b"f1", b"f2"], &mut sys2), 0);
        assert_eq!(sys2.stdout, b"line1\n\nline2\n");
    }

    #[test]
    fn uuencode_uudecode_historical_and_base64_roundtrip() {
        let payload: Vec<u8> = b"Hello, POSIX uuencode!\x00\x01\xff\n".to_vec();

        // Historical roundtrip to file via TestSys + chmod_path verification
        let mut sys = TestSys::default();
        sys.inner.files.insert(b"src.bin".to_vec(), payload.clone());
        sys.inner.stats.insert(
            b"src.bin".to_vec(),
            FileStat {
                mode: 0o100751,
                size: payload.len() as i64,
                ..Default::default()
            },
        );
        assert_eq!(
            run_uuencode(b"uuencode", &[b"src.bin", b"dst.bin"], &mut sys),
            0
        );
        let encoded = sys.inner.stdout.clone();
        assert!(encoded.starts_with(b"begin 751 dst.bin\n"));
        assert!(encoded.ends_with(b"\n`\nend\n"));

        sys.inner.stdout.clear();
        sys.inner.stdin = encoded.clone();
        sys.inner.stdin_pos = 0;
        assert_eq!(run_uudecode(b"uudecode", &[], &mut sys), 0);
        assert_eq!(sys.inner.files.get(b"dst.bin".as_slice()), Some(&payload));
        assert!(sys.inner.chmod_calls.contains(&(b"dst.bin".to_vec(), 0o751)));

        // Base64 (-m) roundtrip to stdout via -o -
        let mut sys_m = MockSys::default();
        sys_m.stdin = payload.clone();
        assert_eq!(
            run_uuencode(b"uuencode", &[b"-m", b"out.bin"], &mut sys_m),
            0
        );
        let enc_m = sys_m.stdout.clone();
        assert!(enc_m.starts_with(b"begin-base64 644 out.bin\n"));
        assert!(enc_m.ends_with(b"====\n"));

        sys_m.stdout.clear();
        sys_m.stdin = enc_m;
        sys_m.stdin_pos = 0;
        assert_eq!(run_uudecode(b"uudecode", &[b"-o", b"-"], &mut sys_m), 0);
        assert_eq!(sys_m.stdout, payload);
    }

    #[test]
    fn compress_lzw_roundtrip_and_exit2_when_larger() {
        // Compressible repetitive input via stdin/stdout and file mode
        let mut big = Vec::new();
        for _ in 0..200 {
            big.extend_from_slice(b"ABCDABCD1234ABCDABCD1234\n");
        }

        let mut sys = TestSys::default();
        sys.inner.files.insert(b"sample.txt".to_vec(), big.clone());
        assert_eq!(run_compress(b"compress", &[b"sample.txt"], &mut sys), 0);
        assert!(!sys.inner.files.contains_key(b"sample.txt".as_slice()));
        let zdata = sys.inner.files.get(b"sample.txt.Z".as_slice()).unwrap().clone();
        assert!(zdata.starts_with(&[0x1f, 0x9d, 0x90]));
        assert!(zdata.len() < big.len());

        assert_eq!(
            run_compress(b"compress", &[b"-d", b"sample.txt.Z"], &mut sys),
            0
        );
        assert_eq!(sys.inner.files.get(b"sample.txt".as_slice()), Some(&big));

        // 12-bit LZW roundtrip via -b 12 -c
        let mut sys12 = MockSys::default();
        sys12.stdin = big.clone();
        assert_eq!(run_compress(b"compress", &[b"-b", b"12"], &mut sys12), 0);
        assert_eq!(sys12.stdout[2], 0x80 | 12);
        let z12 = sys12.stdout.clone();
        sys12.stdout.clear();
        sys12.stdin = z12;
        sys12.stdin_pos = 0;
        assert_eq!(run_compress(b"compress", &[b"-d"], &mut sys12), 0);
        assert_eq!(sys12.stdout, big);

        // File that would not shrink returns exit 2 without -f
        let mut sys_noshrink = TestSys::default();
        sys_noshrink.inner.files.insert(b"tiny.txt".to_vec(), b"ab".to_vec());
        assert_eq!(run_compress(b"compress", &[b"tiny.txt"], &mut sys_noshrink), 2);
        assert!(sys_noshrink.inner.files.contains_key(b"tiny.txt".as_slice()));
        assert!(!sys_noshrink.inner.files.contains_key(b"tiny.txt.Z".as_slice()));

        // With -f, compresses anyway
        assert_eq!(
            run_compress(b"compress", &[b"-f", b"tiny.txt"], &mut sys_noshrink),
            0
        );
        assert!(sys_noshrink.inner.files.contains_key(b"tiny.txt.Z".as_slice()));

        // Unsupported -m algorithm exits > 2
        let mut sys_bad = MockSys::default();
        assert_eq!(run_compress(b"compress", &[b"-m", b"xz"], &mut sys_bad), 3);

        // 9-bit LZW >15KB changing entropy (triggers CLEAR 256) + cross-check with gzip_decompress_bytes
        let mut mixed = Vec::with_capacity(16384);
        for i in 0..16384u32 {
            mixed.push(((i * 37 + (i >> 5)) & 0xff) as u8);
        }
        let z9 = lzw_compress_bytes(&mixed, 9);
        assert_eq!(lzw_decompress_bytes(&z9).as_deref(), Ok(mixed.as_slice()));
        assert_eq!(gzip_decompress_bytes(&z9).as_deref(), Ok(mixed.as_slice()));

        // -g returns unsupported (>2) on compress, and -d -g decodes gzip streams cleanly
        let mut sys_gz = MockSys::default();
        assert_eq!(run_compress(b"compress", &[b"-g"], &mut sys_gz), 3);
        // Valid gzip stream for "hello\n"
        let gz_hello: &[u8] = &[
            0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0xcb, 0x48, 0xcd, 0xc9,
            0xc9, 0xe7, 0x02, 0x00, 0x20, 0x30, 0x3a, 0x36, 0x06, 0x00, 0x00, 0x00,
        ];
        sys_gz.stdin = gz_hello.to_vec();
        assert_eq!(run_compress(b"compress", &[b"-d", b"-g"], &mut sys_gz), 0);
        assert_eq!(sys_gz.stdout, b"hello\n");
    }

    #[test]
    fn getconf_system_and_path_vars() {
        let mut sys = MockSys::default();
        sys.cpu_count = 4;
        sys.files.insert(b"/tmp/test".to_vec(), b"x".to_vec());

        assert_eq!(run_getconf(b"getconf", &[b"_POSIX_VERSION"], &mut sys), 0);
        assert_eq!(sys.stdout, b"202405\n");

        sys.stdout.clear();
        assert_eq!(run_getconf(b"getconf", &[b"_NPROCESSORS_ONLN"], &mut sys), 0);
        assert_eq!(sys.stdout, b"4\n");

        sys.stdout.clear();
        assert_eq!(
            run_getconf(b"getconf", &[b"NAME_MAX", b"/tmp/test"], &mut sys),
            0
        );
        assert_eq!(sys.stdout, b"255\n");

        assert_eq!(
            run_getconf(b"getconf", &[b"NAME_MAX", b"/nonexistent"], &mut sys),
            1
        );
        assert_eq!(run_getconf(b"getconf", &[b"NO_SUCH_VAR"], &mut sys), 1);
    }

    #[test]
    fn iconv_conversions_and_c_s_flags() {
        let mut sys = MockSys::default();
        // UTF-8 "café" -> ISO-8859-1 -> UTF-8
        sys.stdin = "café".as_bytes().to_vec();
        assert_eq!(
            run_iconv(b"iconv", &[b"-f", b"UTF-8", b"-t", b"ISO-8859-1"], &mut sys),
            0
        );
        assert_eq!(sys.stdout, b"caf\xe9");

        // ISO-8859-15 Euro sign 0xA4 -> UTF-8 -> CP1252 (0x80)
        let mut sys2 = MockSys::default();
        sys2.stdin = vec![0xa4];
        assert_eq!(
            run_iconv(b"iconv", &[b"-f", b"ISO-8859-15", b"-t", b"CP1252"], &mut sys2),
            0
        );
        assert_eq!(sys2.stdout, vec![0x80]);

        // Unmappable in ASCII: fail without -c, omit with -c
        let mut sys3 = MockSys::default();
        sys3.stdin = "a€b".as_bytes().to_vec();
        assert_eq!(
            run_iconv(b"iconv", &[b"-f", b"UTF-8", b"-t", b"ASCII", b"-s"], &mut sys3),
            1
        );
        assert!(sys3.stderr.is_empty());

        sys3.stdout.clear();
        sys3.stdin_pos = 0;
        assert_eq!(
            run_iconv(b"iconv", &[b"-f", b"UTF-8", b"-t", b"ASCII", b"-c"], &mut sys3),
            0
        );
        assert_eq!(sys3.stdout, b"ab");

        // UTF-16BE / UTF-16LE / UTF-32 roundtrip + charmap join
        let mut sys4 = MockSys::default();
        sys4.stdin = "A😀".as_bytes().to_vec();
        assert_eq!(
            run_iconv(b"iconv", &[b"-f", b"UTF-8", b"-t", b"UTF-16BE"], &mut sys4),
            0
        );
        let u16be = sys4.stdout.clone();
        sys4.stdout.clear();
        sys4.stdin = u16be;
        sys4.stdin_pos = 0;
        assert_eq!(
            run_iconv(b"iconv", &[b"-f", b"UTF-16BE", b"-t", b"UTF-32LE"], &mut sys4),
            0
        );
        let u32le = sys4.stdout.clone();
        sys4.stdout.clear();
        sys4.stdin = u32le;
        sys4.stdin_pos = 0;
        assert_eq!(
            run_iconv(b"iconv", &[b"-f", b"UTF-32LE", b"-t", b"UTF-8"], &mut sys4),
            0
        );
        assert_eq!(sys4.stdout, "A😀".as_bytes());

        let mut sys_cm = MockSys::default();
        sys_cm.files.insert(
            b"/cm_in".to_vec(),
            b"CHARMAP\n<A> \\x41\n<B> \\x42\nEND CHARMAP\n".to_vec(),
        );
        sys_cm.files.insert(
            b"/cm_out".to_vec(),
            b"CHARMAP\n<A> \\x61\n<B> \\x62\nEND CHARMAP\n".to_vec(),
        );
        sys_cm.stdin = b"ABBA".to_vec();
        assert_eq!(
            run_iconv(b"iconv", &[b"-f", b"/cm_in", b"-t", b"/cm_out"], &mut sys_cm),
            0
        );
        assert_eq!(sys_cm.stdout, b"abba");
    }

    #[test]
    fn localedef_validates_and_writes_metadata() {
        let mut sys = TestSys::default();
        sys.inner.files.insert(
            b"/my.cm".to_vec(),
            b"<code_set_name> UTF-8\nCHARMAP\n<zero> \\x30\nEND CHARMAP\n".to_vec(),
        );
        sys.inner.files.insert(
            b"/my.src".to_vec(),
            b"LC_NUMERIC\ndecimal_point \"<zero>\"\nEND LC_NUMERIC\n".to_vec(),
        );
        assert_eq!(
            run_localedef(
                b"localedef",
                &[b"-f", b"/my.cm", b"-i", b"/my.src", b"/tmp/loc"],
                &mut sys
            ),
            0
        );
        let meta = sys.inner.files.get(b"/tmp/loc".as_slice()).unwrap();
        let meta_str = core::str::from_utf8(meta).unwrap();
        assert!(meta_str.contains("CODESET=UTF-8\n"));
        assert!(meta_str.contains("CATEGORY=LC_NUMERIC (1 statements)\n"));
    }

    #[test]
    fn locale_env_and_keywords() {
        let mut sys = MockSys::default();
        sys.env = vec![
            (b"LANG".to_vec(), b"en_US.UTF-8".to_vec()),
            (b"LC_COLLATE".to_vec(), b"C".to_vec()),
        ];
        assert_eq!(run_locale(b"locale", &[], &mut sys), 0);
        let out_str = core::str::from_utf8(&sys.stdout).unwrap();
        assert!(out_str.contains("LANG=en_US.UTF-8\n"));
        assert!(out_str.contains("LC_CTYPE=\"en_US.UTF-8\"\n"));
        assert!(out_str.contains("LC_COLLATE=C\n"));
        assert!(out_str.contains("LC_ALL=\n"));

        sys.stdout.clear();
        assert_eq!(run_locale(b"locale", &[b"-a"], &mut sys), 0);
        assert_eq!(sys.stdout, b"C\nC.UTF-8\nPOSIX\n");

        sys.stdout.clear();
        assert_eq!(run_locale(b"locale", &[b"-ck", b"decimal_point"], &mut sys), 0);
        assert_eq!(sys.stdout, b"LC_NUMERIC\ndecimal_point=\".\"\n");
    }

    #[test]
    fn time_measures_monotonic_and_proc_stat_ticks() {
        fn bump_proc_stat(sys: &mut TestSys) {
            sys.inner.files.insert(
                b"/proc/self/stat".to_vec(),
                b"123 (rustbox (test)) S 1 1 1 0 -1 0 0 0 0 0 10 20 150 75 20 0\n".to_vec(),
            );
        }

        let mut sys = TestSys::default();
        sys.inner.files.insert(
            b"/proc/self/stat".to_vec(),
            b"123 (rustbox (test)) S 1 1 1 0 -1 0 0 0 0 0 10 20 50 25 20 0\n".to_vec(),
        );
        sys.monotonic_calls = vec![(10, 100_000_000), (11, 350_000_000)];
        sys.exec_result = Some(Ok((42, Vec::new(), Vec::new())));
        sys.exec_hook = Some(bump_proc_stat);

        let rc = run_time(b"time", &[b"-p", b"echo", b"hi"], &mut sys);
        assert_eq!(rc, 42);
        assert_eq!(
            sys.inner.stderr,
            b"real 1.25\nuser 1.00\nsys 0.50\n"
        );

        let mut sys_nf = TestSys::default();
        sys_nf.exec_result = Some(Err(2));
        assert_eq!(run_time(b"time", &[b"no_such_cmd"], &mut sys_nf), 127);

        let mut sys_perm = TestSys::default();
        sys_perm.exec_result = Some(Err(13));
        assert_eq!(run_time(b"time", &[b"./no_exec"], &mut sys_perm), 126);
    }
}
