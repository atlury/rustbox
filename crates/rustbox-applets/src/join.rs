// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use core::cmp::Ordering;
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info,
    format_extra_operand, format_error, format_missing_operand, format_missing_operand_after,
    format_version,
};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::locale::LocaleKind;
use rustbox_core::mcel::scan_mcel;
use rustbox_core::quote::{quote_locale, quote_shell_escape};
use rustbox_sys::Sys;

use crate::common::{
    current_locale, emit_stderr, is_posixly_correct, read_all_stdin, write_stdout_checked,
};

const CHECK_ORDER_VAL: i32 = 256;
const NOCHECK_ORDER_VAL: i32 = 257;
const HEADER_VAL: i32 = 258;

const SPECS: [OptSpec<'static>; 13] = [
    OptSpec { long: "ignore-case", short: Some(b'i'), arg_kind: OptArgKind::None, val: b'i' as i32 },
    OptSpec { long: "check-order", short: None, arg_kind: OptArgKind::None, val: CHECK_ORDER_VAL },
    OptSpec { long: "nocheck-order", short: None, arg_kind: OptArgKind::None, val: NOCHECK_ORDER_VAL },
    OptSpec { long: "zero-terminated", short: Some(b'z'), arg_kind: OptArgKind::None, val: b'z' as i32 },
    OptSpec { long: "header", short: None, arg_kind: OptArgKind::None, val: HEADER_VAL },
    OptSpec { long: "", short: Some(b'a'), arg_kind: OptArgKind::Required, val: b'a' as i32 },
    OptSpec { long: "", short: Some(b'e'), arg_kind: OptArgKind::Required, val: b'e' as i32 },
    OptSpec { long: "", short: Some(b'j'), arg_kind: OptArgKind::Required, val: b'j' as i32 },
    OptSpec { long: "", short: Some(b'o'), arg_kind: OptArgKind::Required, val: b'o' as i32 },
    OptSpec { long: "", short: Some(b't'), arg_kind: OptArgKind::Required, val: b't' as i32 },
    OptSpec { long: "", short: Some(b'v'), arg_kind: OptArgKind::Required, val: b'v' as i32 },
    OptSpec { long: "", short: Some(b'1'), arg_kind: OptArgKind::Required, val: b'1' as i32 },
    OptSpec { long: "", short: Some(b'2'), arg_kind: OptArgKind::Required, val: b'2' as i32 },
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum CheckOrder {
    Default,
    Enabled,
    Disabled,
}

#[derive(Clone, Copy)]
struct OutSpec {
    file: u8,
    field: usize,
}

struct ParsedLine<'a> {
    raw_without_eol: &'a [u8],
    fields: Vec<&'a [u8]>,
}

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " [OPTION]... FILE1 FILE2\n",
            "For each pair of input lines with identical join fields, write a line to\n",
            "standard output.  The default join field is the first, delimited by blanks.\n\n",
            "When FILE1 or FILE2 (not both) is -, read standard input.\n",
            "  -a FILENUM\n",
            "         also print unpairable lines from file FILENUM,\n",
            "         where FILENUM is 1 or 2, corresponding to FILE1 or FILE2\n",
            "  -e STRING\n",
            "         replace missing (empty) input fields with STRING;\n",
            "         I.e., missing fields specified with '-12jo' options\n",
            "  -i, --ignore-case\n",
            "         ignore differences in case when comparing fields\n",
            "  -j FIELD\n",
            "         equivalent to '-1 FIELD -2 FIELD'\n",
            "  -o FORMAT\n",
            "         obey FORMAT while constructing output line\n",
            "  -t CHAR\n",
            "         use CHAR as input and output field separator\n",
            "  -v FILENUM\n",
            "         like -a FILENUM, but suppress joined output lines\n",
            "  -1 FIELD\n",
            "         join on this FIELD of file 1\n",
            "  -2 FIELD\n",
            "         join on this FIELD of file 2\n",
            "      --check-order\n",
            "         check that the input is correctly sorted, even\n",
            "         if all input lines are pairable\n",
            "      --nocheck-order\n",
            "         do not check that the input is correctly sorted\n",
            "      --header\n",
            "         treat the first line in each file as field headers,\n",
            "         print them without trying to pair them\n",
            "  -z, --zero-terminated\n",
            "         line delimiter is NUL, not newline\n",
        )
        .as_bytes(),
    );
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    out.extend_from_slice(
        concat!(
            "\nUnless -t CHAR is given, leading blanks separate fields and are ignored,\n",
            "else fields are separated by CHAR.  Any FIELD is a field number counted\n",
            "from 1.  FORMAT is one or more comma or blank separated specifications,\n",
            "each being 'FILENUM.FIELD' or '0'.  Default FORMAT outputs the join field,\n",
            "the remaining fields from FILE1, the remaining fields from FILE2, all\n",
            "separated by CHAR.  If FORMAT is the keyword 'auto', then the first\n",
            "line of each file determines the number of fields output for each line.\n\n",
            "Important: FILE1 and FILE2 must be sorted on the join fields.\n",
            "E.g., use \"sort -k 1b,1\" if 'join' has no options,\n",
            "or use \"join -t ''\" if 'sort' has no options.\n",
            "Comparisons honor the rules specified by 'LC_COLLATE'.\n",
            "If the input is not sorted and some lines cannot be joined, a\n",
            "warning message will be given.\n",
        )
        .as_bytes(),
    );
    append_ancillary_info(&mut out, "join");
    out
}

fn parse_join_field(
    program_name: &[u8],
    raw: &[u8],
    locale: LocaleKind,
    sys: &mut dyn Sys,
) -> Result<usize, i32> {
    if raw.is_empty() || !raw.iter().all(|b| b.is_ascii_digit()) {
        let mut msg = Vec::from(&b"invalid field number: "[..]);
        msg.extend_from_slice(&quote_locale(raw, locale));
        emit_stderr(sys, &format_error(program_name, None, &msg));
        return Err(1);
    }
    let val = core::str::from_utf8(raw)
        .ok()
        .and_then(|s| s.parse::<u128>().ok())
        .unwrap_or(u128::MAX);
    if val == 0 {
        let mut msg = Vec::from(&b"invalid field number: "[..]);
        msg.extend_from_slice(&quote_locale(raw, locale));
        emit_stderr(sys, &format_error(program_name, None, &msg));
        return Err(1);
    }
    Ok(usize::try_from(val - 1).unwrap_or(isize::MAX as usize))
}

fn set_join_field(
    program_name: &[u8],
    slot: &mut Option<usize>,
    val: usize,
    sys: &mut dyn Sys,
) -> Result<(), i32> {
    if let Some(prev) = *slot {
        if prev != val {
            emit_stderr(
                sys,
                &format_error(
                    program_name,
                    None,
                    format!("incompatible join fields {prev}, {val}").as_bytes(),
                ),
            );
            return Err(1);
        }
    }
    *slot = Some(val);
    Ok(())
}

fn add_field_list(
    program_name: &[u8],
    raw: &[u8],
    outlist: &mut Vec<OutSpec>,
    locale: LocaleKind,
    sys: &mut dyn Sys,
) -> Result<(), i32> {
    let mut pos = 0usize;
    loop {
        let start = pos;
        while pos < raw.len() {
            let g = scan_mcel(&raw[pos..], locale);
            if g.ch == Some(',') || g.is_sep {
                break;
            }
            pos += g.len;
        }
        let item = &raw[start..pos];
        if item == b"0" {
            outlist.push(OutSpec { file: 0, field: 0 });
        } else if (item.starts_with(b"1") || item.starts_with(b"2")) && item.get(1) == Some(&b'.') {
            let file = item[0] - b'0';
            let field = parse_join_field(program_name, &item[2..], locale, sys)?;
            outlist.push(OutSpec { file, field });
        } else if item.starts_with(b"0") {
            let mut msg = Vec::from(&b"invalid field specifier: "[..]);
            msg.extend_from_slice(&quote_locale(item, locale));
            emit_stderr(sys, &format_error(program_name, None, &msg));
            return Err(1);
        } else if item.starts_with(b"1") || item.starts_with(b"2") {
            let mut msg = Vec::from(&b"invalid field specifier: "[..]);
            msg.extend_from_slice(&quote_locale(item, locale));
            emit_stderr(sys, &format_error(program_name, None, &msg));
            return Err(1);
        } else {
            let mut msg = Vec::from(&b"invalid file number in field spec: "[..]);
            msg.extend_from_slice(&quote_locale(item, locale));
            emit_stderr(sys, &format_error(program_name, None, &msg));
            return Err(1);
        }
        if pos >= raw.len() {
            break;
        }
        let g = scan_mcel(&raw[pos..], locale);
        pos += g.len;
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TabSpec {
    Blanks,
    WholeLine,
    Nul,
    Bytes([u8; 4], usize),
}

fn split_records<'a>(data: &'a [u8], eol: u8, tab: TabSpec, locale: LocaleKind) -> Vec<ParsedLine<'a>> {
    let mut lines = Vec::new();
    let mut start = 0usize;
    while start < data.len() {
        let end = data[start..]
            .iter()
            .position(|&b| b == eol)
            .map(|rel| start + rel)
            .unwrap_or(data.len());
        let line_bytes = &data[start..end];
        let mut fields = Vec::new();
        if !line_bytes.is_empty() {
            match tab {
                TabSpec::Blanks => {
                    let mut i = 0usize;
                    while i < line_bytes.len() {
                        while i < line_bytes.len() {
                            let g = scan_mcel(&line_bytes[i..], locale);
                            if g.ch == Some('\n') || g.is_sep {
                                i += g.len;
                            } else {
                                break;
                            }
                        }
                        if i >= line_bytes.len() {
                            break;
                        }
                        let fstart = i;
                        while i < line_bytes.len() {
                            let g = scan_mcel(&line_bytes[i..], locale);
                            if g.ch == Some('\n') || g.is_sep {
                                break;
                            }
                            i += g.len;
                        }
                        fields.push(&line_bytes[fstart..i]);
                    }
                }
                TabSpec::WholeLine => {
                    fields.push(line_bytes);
                }
                TabSpec::Nul => {
                    for part in line_bytes.split(|&b| b == 0) {
                        fields.push(part);
                    }
                }
                TabSpec::Bytes(buf, tlen) => {
                    let sep = &buf[..tlen];
                    let mut i = 0usize;
                    let mut fstart = 0usize;
                    while i + tlen <= line_bytes.len() {
                        let g = scan_mcel(&line_bytes[i..], locale);
                        if g.len == tlen && &line_bytes[i..i + tlen] == sep {
                            fields.push(&line_bytes[fstart..i]);
                            i += g.len;
                            fstart = i;
                        } else {
                            i += g.len;
                        }
                    }
                    fields.push(&line_bytes[fstart..]);
                }
            }
        }
        lines.push(ParsedLine {
            raw_without_eol: line_bytes,
            fields,
        });
        if end < data.len() {
            start = end + 1;
        } else {
            break;
        }
    }
    lines
}

fn cmp_fields(a: &[u8], b: &[u8], ignore_case: bool) -> Ordering {
    if a.is_empty() {
        return if b.is_empty() {
            Ordering::Equal
        } else {
            Ordering::Less
        };
    }
    if b.is_empty() {
        return Ordering::Greater;
    }
    if ignore_case {
        let m = a.len().min(b.len());
        for i in 0..m {
            let ca = a[i].to_ascii_lowercase();
            let cb = b[i].to_ascii_lowercase();
            match ca.cmp(&cb) {
                Ordering::Equal => {}
                ord => return ord,
            }
        }
        a.len().cmp(&b.len())
    } else {
        a.cmp(b)
    }
}

fn line_key<'a>(line: &'a ParsedLine<'a>, jf: usize) -> &'a [u8] {
    line.fields.get(jf).copied().unwrap_or(&[])
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
    let parsed = match parse_getopt_long(
        program_name,
        args,
        &SPECS,
        GetoptMode::ReturnInOrder,
        is_posixly_correct(sys),
        locale,
    ) {
        Ok(p) => p,
        Err(err) => {
            emit_stderr(sys, &err.stderr);
            return 1;
        }
    };

    let mut print_pairables = true;
    let mut print_unpair_1 = false;
    let mut print_unpair_2 = false;
    let mut empty_filler: Option<Vec<u8>> = None;
    let mut ignore_case = false;
    let mut join_field_1: Option<usize> = None;
    let mut join_field_2: Option<usize> = None;
    let mut autoformat = false;
    let mut outlist: Vec<OutSpec> = Vec::new();
    let mut tab = TabSpec::Blanks;
    let mut tab_set = false;
    let mut out_sep: Vec<u8> = b" ".to_vec();
    let mut eol = b'\n';
    let mut check_order = CheckOrder::Default;
    let mut join_header = false;
    let mut operands: Vec<&[u8]> = Vec::new();
    let mut might_be_o: Vec<bool> = Vec::new();
    let mut next_is_o_arg = false;

    for ev in &parsed.events {
        match *ev {
            OptEvent::Help => {
                let text = help_text(program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Version => {
                let text = format_version("join", &["Mike Haertel"]);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Option { val, arg } => {
                let prev_was_o = next_is_o_arg;
                next_is_o_arg = false;
                match val {
                1 => {
                    if let Some(op) = arg {
                        if operands.len() == 2 && might_be_o[0] {
                            let shift = operands.remove(0);
                            might_be_o.remove(0);
                            if let Err(c) = add_field_list(program_name, shift, &mut outlist, locale, sys) {
                                return c;
                            }
                        }
                        operands.push(op);
                        might_be_o.push(prev_was_o);
                        next_is_o_arg = prev_was_o;
                    }
                }
                x if x == b'v' as i32 || x == b'a' as i32 => {
                    if val == b'v' as i32 {
                        print_pairables = false;
                    }
                    let raw = arg.unwrap_or_default();
                    if raw == b"1" {
                        print_unpair_1 = true;
                    } else if raw == b"2" {
                        print_unpair_2 = true;
                    } else {
                        let mut msg = Vec::from(&b"invalid file number: "[..]);
                        msg.extend_from_slice(&quote_locale(raw, locale));
                        emit_stderr(sys, &format_error(program_name, None, &msg));
                        return 1;
                    }
                }
                x if x == b'e' as i32 => {
                    let raw = arg.unwrap_or_default();
                    if let Some(prev) = &empty_filler {
                        if prev.as_slice() != raw {
                            emit_stderr(
                                sys,
                                &format_error(program_name, None, b"conflicting empty-field replacement strings"),
                            );
                            return 1;
                        }
                    } else {
                        empty_filler = Some(raw.to_vec());
                    }
                }
                x if x == b'i' as i32 => ignore_case = true,
                x if x == b'1' as i32 => match parse_join_field(program_name, arg.unwrap_or_default(), locale, sys) {
                    Ok(f) => {
                        if let Err(c) = set_join_field(program_name, &mut join_field_1, f, sys) {
                            return c;
                        }
                    }
                    Err(c) => return c,
                },
                x if x == b'2' as i32 => match parse_join_field(program_name, arg.unwrap_or_default(), locale, sys) {
                    Ok(f) => {
                        if let Err(c) = set_join_field(program_name, &mut join_field_2, f, sys) {
                            return c;
                        }
                    }
                    Err(c) => return c,
                },
                x if x == b'j' as i32 => match parse_join_field(program_name, arg.unwrap_or_default(), locale, sys) {
                    Ok(f) => {
                        if let Err(c) = set_join_field(program_name, &mut join_field_1, f, sys) {
                            return c;
                        }
                        if let Err(c) = set_join_field(program_name, &mut join_field_2, f, sys) {
                            return c;
                        }
                    }
                    Err(c) => return c,
                },
                x if x == b'o' as i32 => {
                    let raw = arg.unwrap_or_default();
                    if raw == b"auto" {
                        autoformat = true;
                    } else {
                        if let Err(c) = add_field_list(program_name, raw, &mut outlist, locale, sys) {
                            return c;
                        }
                        next_is_o_arg = true;
                    }
                }
                x if x == b't' as i32 => {
                    let raw = arg.unwrap_or_default();
                    let new_tab = if raw.is_empty() {
                        TabSpec::WholeLine
                    } else if raw == b"\\0" {
                        out_sep = b"\0".to_vec();
                        TabSpec::Nul
                    } else {
                        let g = scan_mcel(raw, locale);
                        if g.len < raw.len() {
                            let mut msg = Vec::from(&b"multi-character tab "[..]);
                            msg.extend_from_slice(&quote_locale(raw, locale));
                            emit_stderr(sys, &format_error(program_name, None, &msg));
                            return 1;
                        }
                        let mut b = [0u8; 4];
                        b[..g.len].copy_from_slice(raw);
                        out_sep = raw.to_vec();
                        TabSpec::Bytes(b, g.len)
                    };
                    if tab_set && tab != new_tab {
                        emit_stderr(sys, &format_error(program_name, None, b"incompatible tabs"));
                        return 1;
                    }
                    tab = new_tab;
                    tab_set = true;
                }
                x if x == b'z' as i32 => eol = 0,
                CHECK_ORDER_VAL => check_order = CheckOrder::Enabled,
                NOCHECK_ORDER_VAL => check_order = CheckOrder::Disabled,
                HEADER_VAL => join_header = true,
                _ => {}
                }
            }
        }
    }

    operands.extend_from_slice(&parsed.operands);
    if operands.len() < 2 {
        if operands.is_empty() {
            emit_stderr(sys, &format_missing_operand(program_name));
        } else {
            emit_stderr(
                sys,
                &format_missing_operand_after(program_name, operands[operands.len() - 1], locale),
            );
        }
        return 1;
    }
    if operands.len() > 2 {
        emit_stderr(sys, &format_extra_operand(program_name, operands[2], locale));
        return 1;
    }

    let file1 = operands[0];
    let file2 = operands[1];
    if file1 == b"-" && file2 == b"-" {
        emit_stderr(sys, &format_error(program_name, None, b"both files cannot be standard input"));
        return 1;
    }

    let data1 = if file1 == b"-" {
        match read_all_stdin(sys) {
            Ok(d) => d,
            Err(errno) => {
                emit_stderr(sys, &format_error(program_name, Some(errno), &quote_shell_escape(file1, locale)));
                return 1;
            }
        }
    } else {
        match sys.read_file(file1) {
            Ok(d) => d,
            Err(errno) => {
                emit_stderr(sys, &format_error(program_name, Some(errno), &quote_shell_escape(file1, locale)));
                return 1;
            }
        }
    };

    let data2 = if file2 == b"-" {
        match read_all_stdin(sys) {
            Ok(d) => d,
            Err(errno) => {
                emit_stderr(sys, &format_error(program_name, Some(errno), &quote_shell_escape(file2, locale)));
                return 1;
            }
        }
    } else {
        match sys.read_file(file2) {
            Ok(d) => d,
            Err(errno) => {
                emit_stderr(sys, &format_error(program_name, Some(errno), &quote_shell_escape(file2, locale)));
                return 1;
            }
        }
    };

    let jf1 = join_field_1.unwrap_or(0);
    let jf2 = join_field_2.unwrap_or(0);
    let lines1 = split_records(&data1, eol, tab, locale);
    let lines2 = split_records(&data2, eol, tab, locale);

    let autocount1 = if autoformat {
        lines1.first().map(|l| l.fields.len()).unwrap_or(0)
    } else {
        0
    };
    let autocount2 = if autoformat {
        lines2.first().map(|l| l.fields.len()).unwrap_or(0)
    } else {
        0
    };

    let mut out = Vec::new();
    let emit_field = |out: &mut Vec<u8>, line: Option<&ParsedLine<'_>>, fidx: usize| {
        if let Some(l) = line {
            if let Some(val) = l.fields.get(fidx) {
                if !val.is_empty() {
                    out.extend_from_slice(val);
                    return;
                }
            }
        }
        if let Some(filler) = &empty_filler {
            out.extend_from_slice(filler);
        }
    };

    let emit_join = |out: &mut Vec<u8>, l1: Option<&ParsedLine<'_>>, l2: Option<&ParsedLine<'_>>| {
        if !outlist.is_empty() {
            for (idx, spec) in outlist.iter().enumerate() {
                if idx > 0 {
                    out.extend_from_slice(&out_sep);
                }
                match spec.file {
                    0 => match l1 {
                        Some(r1) => emit_field(out, Some(r1), jf1),
                        None => emit_field(out, l2, jf2),
                    },
                    1 => emit_field(out, l1, spec.field),
                    _ => emit_field(out, l2, spec.field),
                }
            }
        } else {
            match l1 {
                Some(r1) => emit_field(out, Some(r1), jf1),
                None => emit_field(out, l2, jf2),
            }
            let prfields = |out: &mut Vec<u8>, line: Option<&ParsedLine<'_>>, jf: usize, ac: usize| {
                let nfields = if autoformat {
                    ac
                } else {
                    line.map_or(0, |l| l.fields.len())
                };
                for fi in 0..jf.min(nfields) {
                    out.extend_from_slice(&out_sep);
                    emit_field(out, line, fi);
                }
                for fi in jf.saturating_add(1)..nfields {
                    out.extend_from_slice(&out_sep);
                    emit_field(out, line, fi);
                }
            };
            prfields(out, l1, jf1, autocount1);
            prfields(out, l2, jf2, autocount2);
        }
        out.push(eol);
    };

    let mut i1 = 0usize;
    let mut i2 = 0usize;
    let mut seen_unpairable = false;
    let mut warned = [false, false];

    let check_sorted = |what: usize,
                        prev: &ParsedLine<'_>,
                        cur: &ParsedLine<'_>,
                        lno: usize,
                        seen_u: bool,
                        warned: &mut [bool; 2],
                        sys: &mut dyn Sys|
     -> Result<(), i32> {
        if check_order == CheckOrder::Disabled || (check_order != CheckOrder::Enabled && !seen_u) {
            return Ok(());
        }
        if warned[what] {
            return Ok(());
        }
        let jf = if what == 0 { jf1 } else { jf2 };
        if cmp_fields(line_key(prev, jf), line_key(cur, jf), ignore_case) == Ordering::Greater {
            let fname = if what == 0 { file1 } else { file2 };
            let line_body = cur.raw_without_eol;
            let mut msg = fname.to_vec();
            msg.extend_from_slice(format!(":{lno}: is not sorted: ").as_bytes());
            msg.extend_from_slice(line_body);
            emit_stderr(sys, &format_error(program_name, None, &msg));
            warned[what] = true;
            if check_order == CheckOrder::Enabled {
                return Err(1);
            }
        }
        Ok(())
    };

    if join_header && (!lines1.is_empty() || !lines2.is_empty()) {
        emit_join(&mut out, lines1.first(), lines2.first());
        if !lines1.is_empty() {
            i1 = 1;
        }
        if !lines2.is_empty() {
            i2 = 1;
        }
    }

    let start1 = i1;
    let start2 = i2;
    while i1 < lines1.len() && i2 < lines2.len() {
        let k1 = line_key(&lines1[i1], jf1);
        let k2 = line_key(&lines2[i2], jf2);
        match cmp_fields(k1, k2, ignore_case) {
            Ordering::Less => {
                if print_unpair_1 {
                    emit_join(&mut out, Some(&lines1[i1]), None);
                }
                i1 += 1;
                if i1 < lines1.len() && i1 > start1 {
                    if let Err(c) = check_sorted(0, &lines1[i1 - 1], &lines1[i1], i1 + 1, seen_unpairable, &mut warned, sys) {
                        if !out.is_empty() {
                            let _ = write_stdout_checked(sys, program_name, &out, 1);
                        }
                        return c;
                    }
                }
                seen_unpairable = true;
            }
            Ordering::Greater => {
                if print_unpair_2 {
                    emit_join(&mut out, None, Some(&lines2[i2]));
                }
                i2 += 1;
                if i2 < lines2.len() && i2 > start2 {
                    if let Err(c) = check_sorted(1, &lines2[i2 - 1], &lines2[i2], i2 + 1, seen_unpairable, &mut warned, sys) {
                        if !out.is_empty() {
                            let _ = write_stdout_checked(sys, program_name, &out, 1);
                        }
                        return c;
                    }
                }
                seen_unpairable = true;
            }
            Ordering::Equal => {
                let mut e1 = i1 + 1;
                while e1 < lines1.len() {
                    if e1 > start1 {
                        if let Err(c) = check_sorted(0, &lines1[e1 - 1], &lines1[e1], e1 + 1, seen_unpairable, &mut warned, sys) {
                            if !out.is_empty() {
                                let _ = write_stdout_checked(sys, program_name, &out, 1);
                            }
                            return c;
                        }
                    }
                    if cmp_fields(line_key(&lines1[e1], jf1), k2, ignore_case) != Ordering::Equal {
                        break;
                    }
                    e1 += 1;
                }
                let mut e2 = i2 + 1;
                while e2 < lines2.len() {
                    if e2 > start2 {
                        if let Err(c) = check_sorted(1, &lines2[e2 - 1], &lines2[e2], e2 + 1, seen_unpairable, &mut warned, sys) {
                            if !out.is_empty() {
                                let _ = write_stdout_checked(sys, program_name, &out, 1);
                            }
                            return c;
                        }
                    }
                    if cmp_fields(k1, line_key(&lines2[e2], jf2), ignore_case) != Ordering::Equal {
                        break;
                    }
                    e2 += 1;
                }
                if print_pairables {
                    for a in i1..e1 {
                        for b in i2..e2 {
                            emit_join(&mut out, Some(&lines1[a]), Some(&lines2[b]));
                        }
                    }
                }
                i1 = e1;
                i2 = e2;
            }
        }
    }

    let checktail = check_order != CheckOrder::Disabled && !(warned[0] && warned[1]);
    if (print_unpair_1 || checktail) && i1 < lines1.len() {
        while i1 < lines1.len() {
            if i1 > start1 {
                if let Err(c) = check_sorted(0, &lines1[i1 - 1], &lines1[i1], i1 + 1, seen_unpairable, &mut warned, sys) {
                    if !out.is_empty() {
                        let _ = write_stdout_checked(sys, program_name, &out, 1);
                    }
                    return c;
                }
            }
            if print_unpair_1 {
                emit_join(&mut out, Some(&lines1[i1]), None);
            }
            if warned[0] && !print_unpair_1 {
                break;
            }
            i1 += 1;
        }
    }

    if (print_unpair_2 || checktail) && i2 < lines2.len() {
        while i2 < lines2.len() {
            if i2 > start2 {
                if let Err(c) = check_sorted(1, &lines2[i2 - 1], &lines2[i2], i2 + 1, seen_unpairable, &mut warned, sys) {
                    if !out.is_empty() {
                        let _ = write_stdout_checked(sys, program_name, &out, 1);
                    }
                    return c;
                }
            }
            if print_unpair_2 {
                emit_join(&mut out, None, Some(&lines2[i2]));
            }
            if warned[1] && !print_unpair_2 {
                break;
            }
            i2 += 1;
        }
    }

    if let Err(code) = write_stdout_checked(sys, program_name, &out, 1) {
        return code;
    }

    if warned[0] || warned[1] {
        emit_stderr(sys, &format_error(program_name, None, b"input is not in sorted order"));
        return 1;
    }
    0
}
