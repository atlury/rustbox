// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::diag::{format_error, format_version};
use rustbox_core::getopt::{GetoptMode, OptEvent, OptSpec};
use rustbox_core::quote::quote_shell_escape;
use rustbox_sedes::compat::{CompiledRegex, RegexSyntax, compile_regex};
use rustbox_sys::primitives::Sys;

use crate::common::{current_locale, emit_stderr, write_stdout_checked};

const SPECS: [OptSpec<'static>; 3] = [
    OptSpec::flag("before", b'b'),
    OptSpec::flag("regex", b'r'),
    OptSpec::req("separator", b's'),
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    crate::common::gnu_help(
        program_name,
        concat!(
            " [OPTION]... [FILE]...\n",
            "Write each FILE to standard output, last line first.\n\n",
            "With no FILE, or when FILE is -, read standard input.\n\n",
            "Mandatory arguments to long options are mandatory for short options too.\n",
            "  -b, --before             attach the separator before instead of after\n",
            "  -r, --regex              interpret the separator as a regular expression\n",
            "  -s, --separator=STRING   use STRING as the separator instead of newline\n",
        )
        .as_bytes(),
        concat!(
            "\n",
            "Non-seekable input is buffered to $TMPDIR, defaulting to /tmp.\n",
        )
        .as_bytes(),
        "tac",
    )
}

fn find_literal_backward(hay: &[u8], limit: usize, sep: &[u8]) -> Option<(usize, usize)> {
    let slen = sep.len();
    if limit < slen || slen == 0 {
        return None;
    }
    let mut pos = limit - slen;
    loop {
        if &hay[pos..pos + slen] == sep {
            return Some((pos, pos + slen));
        }
        if pos == 0 {
            return None;
        }
        pos -= 1;
    }
}

fn read_exact_at(
    reader: &rustbox_sys::stream::Reader,
    mut off: u64,
    mut dst: &mut [u8],
) -> bool {
    while !dst.is_empty() {
        match reader.read_at(off, dst) {
            Ok(0) | Err(_) => return false,
            Ok(got) => {
                off += got as u64;
                dst = &mut dst[got..];
            }
        }
    }
    true
}

fn stream_tac_seekable(
    reader: &rustbox_sys::stream::Reader,
    size: u64,
    sep: u8,
    program_name: &[u8],
    sys: &mut Sys,
    out: &mut Vec<u8>,
) -> Result<bool, i32> {
    let mut buf = alloc::boxed::Box::new([0u8; 65536]);
    let mut carry_parts: Vec<Vec<u8>> = Vec::new();
    let mut cur_end = size;
    let mut first_time = true;
    out.clear();

    while cur_end > 0 {
        let chunk_len = (cur_end.min(buf.len() as u64)) as usize;
        let chunk_off = cur_end - chunk_len as u64;
        if !read_exact_at(reader, chunk_off, &mut buf[..chunk_len]) {
            return Ok(false);
        }
        let mut local_past = chunk_len;
        let mut pos = chunk_len;
        while let Some(hit) = rustbox_sedes::bytes::memrchr(sep, &buf[..pos]) {
            let match_end = hit + 1;
            if !first_time || match_end != local_past || !carry_parts.is_empty() {
                out.extend_from_slice(&buf[match_end..local_past]);
                for part in carry_parts.drain(..).rev() {
                    out.extend_from_slice(&part);
                }
                if out.len() >= 65536 {
                    write_stdout_checked(sys, program_name, out, 1)?;
                    out.clear();
                }
            } else {
                carry_parts.clear();
            }
            local_past = match_end;
            first_time = false;
            pos = hit;
        }
        if local_past > 0 {
            carry_parts.push(buf[..local_past].to_vec());
        }
        cur_end = chunk_off;
    }

    for part in carry_parts.drain(..).rev() {
        out.extend_from_slice(&part);
        if out.len() >= 65536 {
            write_stdout_checked(sys, program_name, out, 1)?;
            out.clear();
        }
    }
    if !out.is_empty() {
        write_stdout_checked(sys, program_name, out, 1)?;
        out.clear();
    }
    Ok(true)
}

fn reverse_records(
    data: &[u8],
    sep: &[u8],
    regex: Option<&CompiledRegex>,
    separator_ends_record: bool,
    out: &mut Vec<u8>,
) {
    let mut past_end = data.len();
    let mut i = data.len();
    let mut first_time = true;

    loop {
        let matched = if let Some(re) = regex {
            re.search_backward(data, i)
        } else {
            find_literal_backward(data, i, sep)
        };

        let Some((match_start, match_end)) = matched else {
            out.extend_from_slice(&data[..past_end]);
            break;
        };

        if separator_ends_record {
            if !first_time || match_end != past_end {
                out.extend_from_slice(&data[match_end..past_end]);
            }
            past_end = match_end;
            first_time = false;
            i = match_start;
        } else {
            out.extend_from_slice(&data[match_start..past_end]);
            past_end = match_start;
            i = match_start;
        }
    }
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut Sys) -> i32 {
    let locale = current_locale(sys);
    let parsed = parse_cli_or_ret!(
        program_name,
        args,
        &SPECS,
        GetoptMode::Permute,
        locale,
        1,
        sys
    );

    let mut separator_ends_record = true;
    let mut use_regex = false;
    let mut separator: &[u8] = b"\n";

    for ev in &parsed.events {
        match ev {
            OptEvent::Help => {
                return crate::common::emit_stdout_exit(
                    sys,
                    program_name,
                    &help_text(program_name),
                    1,
                );
            }
            OptEvent::Version => {
                return crate::common::emit_stdout_exit(
                    sys,
                    program_name,
                    &format_version("tac", &["Jay Lepreau", "David MacKenzie"]),
                    1,
                );
            }
            OptEvent::Option { val, arg } => match *val as u8 {
                b'b' => separator_ends_record = false,
                b'r' => use_regex = true,
                b's' => separator = arg.unwrap_or(b""),
                _ => {}
            },
        }
    }

    let compiled_re = if use_regex {
        if separator.is_empty() {
            emit_stderr(
                sys,
                &format_error(program_name, None, b"separator cannot be empty"),
            );
            return 1;
        }
        match compile_regex(separator, RegexSyntax::GnuDefault) {
            Ok(re) => Some(re),
            Err(errmsg) => {
                emit_stderr(sys, &format_error(program_name, None, errmsg));
                return 1;
            }
        }
    } else {
        None
    };

    let lit_sep: &[u8] = if separator.is_empty() {
        b"\0"
    } else {
        separator
    };
    let files: Vec<&[u8]> = if parsed.operands.is_empty() {
        vec![b"-".as_slice()]
    } else {
        parsed.operands
    };

    if let Err(error) = sys.checksum_inputs(&files, false) {
        emit_stderr(sys, error.as_bytes());
        return 1;
    }
    let mut ok = true;
    let mut out = Vec::new();
    for &file in &files {
        if compiled_re.is_none()
            && separator_ends_record
            && lit_sep.len() == 1
            && let Ok(reader) = sys.reader(file)
            && let Some((size, blocks)) = reader.regular_size_and_blocks()
            && size > 65536
            && blocks > 0
        {
            match stream_tac_seekable(&reader, size, lit_sep[0], program_name, sys, &mut out) {
                Ok(true) => continue,
                Ok(false) => {}
                Err(code) => return code,
            }
        }
        match sys.read_file(file) {
            Ok(data) => {
                out.clear();
                reverse_records(
                    &data,
                    lit_sep,
                    compiled_re.as_ref(),
                    separator_ends_record,
                    &mut out,
                );
                if !out.is_empty() {
                    if let Err(code) = write_stdout_checked(sys, program_name, &out, 1) {
                        return code;
                    }
                }
            }
            Err(errno) => {
                emit_stderr(
                    sys,
                    &format_error(program_name, Some(errno), &quote_shell_escape(file, locale)),
                );
                ok = false;
            }
        }
    }

    if ok { 0 } else { 1 }
}
