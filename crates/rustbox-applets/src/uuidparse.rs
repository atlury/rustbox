// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    format_ul_exclusive_err, format_ul_version, format_ul_warnx, format_utc_iso_usec,
    scols_column_width, uuid_extract_unix_usec, uuid_parse, uuid_variant_code,
    uuid_version_nibble,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Col {
    Uuid = 0,
    Variant = 1,
    Type = 2,
    Time = 3,
}

impl Col {
    fn hdr(self) -> &'static [u8] {
        match self {
            Col::Uuid => b"UUID",
            Col::Variant => b"VARIANT",
            Col::Type => b"TYPE",
            Col::Time => b"TIME",
        }
    }

    fn json_key(self) -> &'static [u8] {
        match self {
            Col::Uuid => b"uuid",
            Col::Variant => b"variant",
            Col::Type => b"type",
            Col::Time => b"time",
        }
    }

    fn whint(self) -> usize {
        match self {
            Col::Uuid => 37,
            Col::Variant => 9,
            Col::Type => 10,
            Col::Time => 31,
        }
    }

    fn from_name(name: &[u8]) -> Option<Self> {
        if name.eq_ignore_ascii_case(b"UUID") {
            Some(Col::Uuid)
        } else if name.eq_ignore_ascii_case(b"VARIANT") {
            Some(Col::Variant)
        } else if name.eq_ignore_ascii_case(b"TYPE") {
            Some(Col::Type)
        } else if name.eq_ignore_ascii_case(b"TIME") {
            Some(Col::Time)
        } else {
            None
        }
    }
}

const SPECS: [OptSpec<'static>; 6] = [
    OptSpec {
        long: "json",
        short: Some(b'J'),
        arg_kind: OptArgKind::None,
        val: b'J' as i32,
    },
    OptSpec {
        long: "noheadings",
        short: Some(b'n'),
        arg_kind: OptArgKind::None,
        val: b'n' as i32,
    },
    OptSpec {
        long: "output",
        short: Some(b'o'),
        arg_kind: OptArgKind::Required,
        val: b'o' as i32,
    },
    OptSpec {
        long: "raw",
        short: Some(b'r'),
        arg_kind: OptArgKind::None,
        val: b'r' as i32,
    },
    OptSpec {
        long: "version",
        short: Some(b'V'),
        arg_kind: OptArgKind::None,
        val: b'V' as i32,
    },
    OptSpec {
        long: "help",
        short: Some(b'h'),
        arg_kind: OptArgKind::None,
        val: b'h' as i32,
    },
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let short = short_program_name(program_name);
    let mut out = Vec::new();
    out.extend_from_slice(b"\nUsage:\n ");
    out.extend_from_slice(short);
    out.extend_from_slice(
        b" [options] <uuid ...>\n\nOptions:\n -J, --json             use JSON output format\n -n, --noheadings       don't print headings\n -o, --output <list>    COLUMNS to display (see below)\n -r, --raw              use the raw output format\n -h, --help             display this help\n -V, --version          display version\n\nAvailable output columns:\n     UUID  unique identifier\n  VARIANT  variant name\n     TYPE  type name\n     TIME  timestamp\n\nFor more details see uuidparse(1).\n",
    );
    out
}

fn read_all_stdin(sys: &mut dyn Sys) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match sys.read_stdin(&mut buf) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(4) => continue, // EINTR
            Err(_) => break,
        }
    }
    out
}

fn scan_stdin_uuids(data: &[u8]) -> Vec<Vec<u8>> {
    let mut tokens = Vec::new();
    let mut i = 0usize;
    while i < data.len() {
        while i < data.len() && matches!(data[i], b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c) {
            i += 1;
        }
        if i >= data.len() {
            break;
        }
        let start = i;
        while i < data.len() && (i - start) < 36 && !matches!(data[i], b' ' | b'\t' | b'\n') {
            i += 1;
        }
        if i > start {
            tokens.push(data[start..i].to_vec());
        }
        if i < data.len() {
            i += 1;
        }
    }
    tokens
}

fn eval_cell(col: Col, input: &[u8]) -> Option<Vec<u8>> {
    let parsed = uuid_parse(input);
    match col {
        Col::Uuid => Some(input.to_vec()),
        Col::Variant => match parsed {
            None => Some(b"invalid".to_vec()),
            Some(uu) => Some(
                match uuid_variant_code(uu[8]) {
                    0 => b"NCS".as_slice(),
                    1 => b"DCE".as_slice(),
                    2 => b"Microsoft".as_slice(),
                    _ => b"other".as_slice(),
                }
                .to_vec(),
            ),
        },
        Col::Type => match parsed {
            None => Some(b"invalid".to_vec()),
            Some(uu) => {
                if uuid_variant_code(uu[8]) != 1 {
                    return None;
                }
                let label: &[u8] = match uuid_version_nibble(uu[6]) {
                    0 => {
                        if uu == [0u8; 16] {
                            b"nil"
                        } else {
                            b"unknown"
                        }
                    }
                    1 => b"time-based",
                    2 => b"DCE",
                    3 => b"name-based",
                    4 => b"random",
                    5 => b"sha1-based",
                    6 => b"time-v6",
                    7 => b"time-v7",
                    8 => b"vendor",
                    _ => b"unknown",
                };
                Some(label.to_vec())
            }
        },
        Col::Time => match parsed {
            None => Some(b"invalid".to_vec()),
            Some(uu) => {
                if uuid_variant_code(uu[8]) != 1 {
                    return None;
                }
                let ver = uuid_version_nibble(uu[6]);
                if matches!(ver, 1 | 6 | 7) {
                    uuid_extract_unix_usec(&uu).map(|(sec, usec)| format_utc_iso_usec(sec, usec, b' '))
                } else {
                    None
                }
            }
        },
    }
}

fn push_json_escaped(out: &mut Vec<u8>, bytes: &[u8]) {
    out.push(b'"');
    for &b in bytes {
        match b {
            b'"' => out.extend_from_slice(b"\\\""),
            b'\\' => out.extend_from_slice(b"\\\\"),
            0x08 => out.extend_from_slice(b"\\b"),
            0x0c => out.extend_from_slice(b"\\f"),
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\r' => out.extend_from_slice(b"\\r"),
            b'\t' => out.extend_from_slice(b"\\t"),
            0..=0x1f => {
                let hex = b"0123456789abcdef";
                out.extend_from_slice(b"\\u00");
                out.push(hex[usize::from(b >> 4)]);
                out.push(hex[usize::from(b & 0x0f)]);
            }
            _ => out.push(b),
        }
    }
    out.push(b'"');
}

fn format_json(cols: &[Col], rows: &[Vec<Option<Vec<u8>>>]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"{\n   \"uuids\": [\n");
    for (r_idx, row) in rows.iter().enumerate() {
        out.extend_from_slice(b"      {\n");
        for (c_idx, col) in cols.iter().enumerate() {
            out.extend_from_slice(b"         \"");
            out.extend_from_slice(col.json_key());
            out.extend_from_slice(b"\": ");
            match &row[c_idx] {
                Some(val) => push_json_escaped(&mut out, val),
                None => out.extend_from_slice(b"null"),
            }
            if c_idx + 1 < cols.len() {
                out.push(b',');
            }
            out.push(b'\n');
        }
        out.extend_from_slice(b"      }");
        if r_idx + 1 < rows.len() {
            out.push(b',');
        }
        out.push(b'\n');
    }
    out.extend_from_slice(b"   ]\n}\n");
    out
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
    let parsed = match parse_getopt_long(
        program_name,
        args,
        &SPECS,
        GetoptMode::Permute,
        is_posixly_correct(sys),
        locale,
    ) {
        Ok(p) => p,
        Err(err) => {
            emit_stderr(sys, &err.stderr);
            return 1;
        }
    };

    let mut json = false;
    let mut no_headings = false;
    let mut raw = false;
    let mut outarg: Option<&[u8]> = None;

    for ev in &parsed.events {
        match *ev {
            OptEvent::Help => {
                let text = help_text(program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(c) => c,
                };
            }
            OptEvent::Version => {
                let text = format_ul_version(program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(c) => c,
                };
            }
            OptEvent::Option { val, arg } => match val {
                x if x == b'h' as i32 => {
                    let text = help_text(program_name);
                    return match write_stdout_checked(sys, program_name, &text, 1) {
                        Ok(()) => 0,
                        Err(c) => c,
                    };
                }
                x if x == b'V' as i32 => {
                    let text = format_ul_version(program_name);
                    return match write_stdout_checked(sys, program_name, &text, 1) {
                        Ok(()) => 0,
                        Err(c) => c,
                    };
                }
                x if x == b'J' as i32 => {
                    if raw {
                        emit_stderr(sys, &format_ul_exclusive_err(program_name, b"json", b"raw"));
                        return 1;
                    }
                    json = true;
                }
                x if x == b'r' as i32 => {
                    if json {
                        emit_stderr(sys, &format_ul_exclusive_err(program_name, b"json", b"raw"));
                        return 1;
                    }
                    raw = true;
                }
                x if x == b'n' as i32 => no_headings = true,
                x if x == b'o' as i32 => outarg = arg,
                _ => return 1,
            },
        }
    }

    let mut cols = alloc::vec![Col::Uuid, Col::Variant, Col::Type, Col::Time];
    if let Some(spec) = outarg {
        let list = if let Some(rest) = spec.strip_prefix(b"+") {
            rest
        } else {
            cols.clear();
            spec
        };
        for item in list.split(|&b| b == b',') {
            if cols.len() >= 8 {
                break;
            }
            match Col::from_name(item) {
                Some(col) => cols.push(col),
                None => {
                    let mut msg = b"unknown column: ".to_vec();
                    msg.extend_from_slice(item);
                    emit_stderr(sys, &format_ul_warnx(program_name, &msg));
                    return 1;
                }
            }
        }
    }

    let inputs: Vec<Vec<u8>> = if !parsed.operands.is_empty() {
        parsed.operands.iter().map(|s| s.to_vec()).collect()
    } else {
        let stdin_bytes = read_all_stdin(sys);
        scan_stdin_uuids(&stdin_bytes)
    };

    let mut rows: Vec<Vec<Option<Vec<u8>>>> = Vec::with_capacity(inputs.len());
    for item in &inputs {
        let mut cells = Vec::with_capacity(cols.len());
        for &col in &cols {
            cells.push(eval_cell(col, item));
        }
        rows.push(cells);
    }

    let out = if json {
        format_json(&cols, &rows)
    } else if rows.is_empty() || cols.is_empty() {
        Vec::new()
    } else if raw {
        let mut buf = Vec::new();
        if !no_headings {
            for (idx, col) in cols.iter().enumerate() {
                if idx > 0 {
                    buf.push(b' ');
                }
                buf.extend_from_slice(col.hdr());
            }
            buf.push(b'\n');
        }
        for row in &rows {
            for (idx, cell) in row.iter().enumerate() {
                if idx > 0 {
                    buf.push(b' ');
                }
                if let Some(bytes) = cell {
                    buf.extend_from_slice(bytes);
                }
            }
            buf.push(b'\n');
        }
        buf
    } else {
        let mut widths = Vec::with_capacity(cols.len());
        for (j, col) in cols.iter().enumerate() {
            let wmax = rows
                .iter()
                .map(|r| r[j].as_deref().unwrap_or(b"").len())
                .max()
                .unwrap_or(0);
            widths.push(scols_column_width(
                wmax,
                col.hdr().len(),
                col.whint(),
                no_headings,
            ));
        }
        let mut buf = Vec::new();
        if !no_headings {
            for (j, col) in cols.iter().enumerate() {
                let hdr = col.hdr();
                buf.extend_from_slice(hdr);
                if j + 1 < cols.len() {
                    let pad = widths[j].saturating_sub(hdr.len()) + 1;
                    buf.resize(buf.len() + pad, b' ');
                }
            }
            buf.push(b'\n');
        }
        for row in &rows {
            for (j, cell) in row.iter().enumerate() {
                let bytes = cell.as_deref().unwrap_or(b"");
                buf.extend_from_slice(bytes);
                if j + 1 < cols.len() {
                    let pad = widths[j].saturating_sub(bytes.len()) + 1;
                    buf.resize(buf.len() + pad, b' ');
                }
            }
            buf.push(b'\n');
        }
        buf
    };

    if out.is_empty() {
        return 0;
    }
    match write_stdout_checked(sys, program_name, &out, 1) {
        Ok(()) => 0,
        Err(c) => c,
    }
}
