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
    LineStream, current_locale, emit_stderr, is_posixly_correct, write_stdout_checked,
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

struct OwnedLine {
    raw_without_eol: Vec<u8>,
    fields: Vec<(usize, usize)>,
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

fn parse_owned_line(raw: Vec<u8>, tab: TabSpec, locale: LocaleKind) -> OwnedLine {
    let mut fields = Vec::new();
    let line_bytes = raw.as_slice();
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
                    fields.push((fstart, i));
                }
            }
            TabSpec::WholeLine => {
                fields.push((0, line_bytes.len()));
            }
            TabSpec::Nul => {
                let mut fstart = 0usize;
                for (idx, &b) in line_bytes.iter().enumerate() {
                    if b == 0 {
                        fields.push((fstart, idx));
                        fstart = idx + 1;
                    }
                }
                fields.push((fstart, line_bytes.len()));
            }
            TabSpec::Bytes(buf, tlen) => {
                let sep = &buf[..tlen];
                let mut i = 0usize;
                let mut fstart = 0usize;
                while i + tlen <= line_bytes.len() {
                    let g = scan_mcel(&line_bytes[i..], locale);
                    if g.len == tlen && &line_bytes[i..i + tlen] == sep {
                        fields.push((fstart, i));
                        i += g.len;
                        fstart = i;
                    } else {
                        i += g.len;
                    }
                }
                fields.push((fstart, line_bytes.len()));
            }
        }
    }
    OwnedLine {
        raw_without_eol: raw,
        fields,
    }
}

fn next_owned_line(
    stream: &mut LineStream,
    eol: u8,
    tab: TabSpec,
    locale: LocaleKind,
    filename: &[u8],
    program_name: &[u8],
    sys: &mut dyn Sys,
) -> Result<Option<OwnedLine>, i32> {
    let mut raw = Vec::new();
    match stream.next_record(eol, &mut raw, sys) {
        Ok(Some(_)) => Ok(Some(parse_owned_line(raw, tab, locale))),
        Ok(None) => Ok(None),
        Err(errno) => {
            emit_stderr(
                sys,
                &format_error(program_name, Some(errno), &quote_shell_escape(filename, locale)),
            );
            Err(1)
        }
    }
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

fn line_key<'a>(line: &'a OwnedLine, jf: usize) -> &'a [u8] {
    line.fields
        .get(jf)
        .map_or(&[], |&(a, b)| &line.raw_without_eol[a..b])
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

    let mut s1 = match LineStream::open(file1, sys) {
        Ok(s) => s,
        Err(errno) => {
            emit_stderr(sys, &format_error(program_name, Some(errno), &quote_shell_escape(file1, locale)));
            return 1;
        }
    };
    let mut s2 = match LineStream::open(file2, sys) {
        Ok(s) => s,
        Err(errno) => {
            s1.close(sys);
            emit_stderr(sys, &format_error(program_name, Some(errno), &quote_shell_escape(file2, locale)));
            return 1;
        }
    };

    let jf1 = join_field_1.unwrap_or(0);
    let jf2 = join_field_2.unwrap_or(0);
    let mut cur1 = match next_owned_line(&mut s1, eol, tab, locale, file1, program_name, sys) {
        Ok(v) => v,
        Err(c) => {
            s1.close(sys);
            s2.close(sys);
            return c;
        }
    };
    let mut cur2 = match next_owned_line(&mut s2, eol, tab, locale, file2, program_name, sys) {
        Ok(v) => v,
        Err(c) => {
            s1.close(sys);
            s2.close(sys);
            return c;
        }
    };
    let mut lno1 = usize::from(cur1.is_some());
    let mut lno2 = usize::from(cur2.is_some());

    let autocount1 = if autoformat {
        cur1.as_ref().map(|l| l.fields.len()).unwrap_or(0)
    } else {
        0
    };
    let autocount2 = if autoformat {
        cur2.as_ref().map(|l| l.fields.len()).unwrap_or(0)
    } else {
        0
    };

    let mut out = Vec::new();
    let emit_field = |out: &mut Vec<u8>, line: Option<&OwnedLine>, fidx: usize| {
        if let Some(l) = line {
            if let Some(&(a, b)) = l.fields.get(fidx) {
                let val = &l.raw_without_eol[a..b];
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

    let emit_join = |out: &mut Vec<u8>, l1: Option<&OwnedLine>, l2: Option<&OwnedLine>| {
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
            let prfields = |out: &mut Vec<u8>, line: Option<&OwnedLine>, jf: usize, ac: usize| {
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

    let mut seen_unpairable = false;
    let mut warned = [false, false];

    let check_sorted = |what: usize,
                        prev: &OwnedLine,
                        cur: &OwnedLine,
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
            let mut msg = fname.to_vec();
            msg.extend_from_slice(format!(":{lno}: is not sorted: ").as_bytes());
            msg.extend_from_slice(&cur.raw_without_eol);
            emit_stderr(sys, &format_error(program_name, None, &msg));
            warned[what] = true;
            if check_order == CheckOrder::Enabled {
                return Err(1);
            }
        }
        Ok(())
    };

    if join_header && (cur1.is_some() || cur2.is_some()) {
        emit_join(&mut out, cur1.as_ref(), cur2.as_ref());
        if cur1.is_some() {
            cur1 = match next_owned_line(&mut s1, eol, tab, locale, file1, program_name, sys) {
                Ok(v) => v,
                Err(c) => {
                    s1.close(sys);
                    s2.close(sys);
                    return c;
                }
            };
            if cur1.is_some() {
                lno1 += 1;
            }
        }
        if cur2.is_some() {
            cur2 = match next_owned_line(&mut s2, eol, tab, locale, file2, program_name, sys) {
                Ok(v) => v,
                Err(c) => {
                    s1.close(sys);
                    s2.close(sys);
                    return c;
                }
            };
            if cur2.is_some() {
                lno2 += 1;
            }
        }
    }

    let advance_one = |what: usize,
                       stream: &mut LineStream,
                       cur_slot: &mut Option<OwnedLine>,
                       lno: &mut usize,
                       seen_u: bool,
                       warned: &mut [bool; 2],
                       out: &mut Vec<u8>,
                       sys: &mut dyn Sys|
     -> Result<Option<OwnedLine>, i32> {
        let prev = cur_slot.take();
        let fname = if what == 0 { file1 } else { file2 };
        let next = next_owned_line(stream, eol, tab, locale, fname, program_name, sys)?;
        if let (Some(p), Some(n)) = (prev.as_ref(), next.as_ref()) {
            *lno += 1;
            if let Err(c) = check_sorted(what, p, n, *lno, seen_u, warned, sys) {
                if !out.is_empty() {
                    let _ = write_stdout_checked(sys, program_name, out, 1);
                }
                return Err(c);
            }
        }
        *cur_slot = next;
        Ok(prev)
    };

    while cur1.is_some() && cur2.is_some() {
        let ord = {
            let k1 = line_key(cur1.as_ref().unwrap(), jf1);
            let k2 = line_key(cur2.as_ref().unwrap(), jf2);
            cmp_fields(k1, k2, ignore_case)
        };
        match ord {
            Ordering::Less => {
                if print_unpair_1 {
                    emit_join(&mut out, cur1.as_ref(), None);
                }
                if let Err(c) = advance_one(0, &mut s1, &mut cur1, &mut lno1, seen_unpairable, &mut warned, &mut out, sys) {
                    s1.close(sys);
                    s2.close(sys);
                    return c;
                }
                seen_unpairable = true;
            }
            Ordering::Greater => {
                if print_unpair_2 {
                    emit_join(&mut out, None, cur2.as_ref());
                }
                if let Err(c) = advance_one(1, &mut s2, &mut cur2, &mut lno2, seen_unpairable, &mut warned, &mut out, sys) {
                    s1.close(sys);
                    s2.close(sys);
                    return c;
                }
                seen_unpairable = true;
            }
            Ordering::Equal => {
                let mut group1: Vec<OwnedLine> = Vec::new();
                let mut group2: Vec<OwnedLine> = Vec::new();
                let key_ref = line_key(cur1.as_ref().unwrap(), jf1).to_vec();
                loop {
                    let prev1 = match advance_one(0, &mut s1, &mut cur1, &mut lno1, seen_unpairable, &mut warned, &mut out, sys) {
                        Ok(Some(p)) => p,
                        Ok(None) => break,
                        Err(c) => {
                            s1.close(sys);
                            s2.close(sys);
                            return c;
                        }
                    };
                    if print_pairables {
                        group1.push(prev1);
                    }
                    let same_k1 = cur1
                        .as_ref()
                        .is_some_and(|n| cmp_fields(line_key(n, jf1), &key_ref, ignore_case) == Ordering::Equal);
                    if !same_k1 {
                        break;
                    }
                }
                loop {
                    let prev2 = match advance_one(1, &mut s2, &mut cur2, &mut lno2, seen_unpairable, &mut warned, &mut out, sys) {
                        Ok(Some(p)) => p,
                        Ok(None) => break,
                        Err(c) => {
                            s1.close(sys);
                            s2.close(sys);
                            return c;
                        }
                    };
                    if print_pairables {
                        group2.push(prev2);
                    }
                    let same_k2 = cur2
                        .as_ref()
                        .is_some_and(|n| cmp_fields(&key_ref, line_key(n, jf2), ignore_case) == Ordering::Equal);
                    if !same_k2 {
                        break;
                    }
                }
                if print_pairables {
                    for a in &group1 {
                        for b in &group2 {
                            emit_join(&mut out, Some(a), Some(b));
                            if out.len() >= 4096 {
                                if let Err(code) = write_stdout_checked(sys, program_name, &out, 1) {
                                    s1.close(sys);
                                    s2.close(sys);
                                    return code;
                                }
                                out.clear();
                            }
                        }
                    }
                }
            }
        }
        if out.len() >= 4096 {
            if let Err(code) = write_stdout_checked(sys, program_name, &out, 1) {
                s1.close(sys);
                s2.close(sys);
                return code;
            }
            out.clear();
        }
    }

    let checktail = check_order != CheckOrder::Disabled && !(warned[0] && warned[1]);
    if (print_unpair_1 || checktail) && cur1.is_some() {
        while let Some(c1) = cur1.as_ref() {
            if print_unpair_1 {
                emit_join(&mut out, Some(c1), None);
                if out.len() >= 4096 {
                    if let Err(code) = write_stdout_checked(sys, program_name, &out, 1) {
                        s1.close(sys);
                        s2.close(sys);
                        return code;
                    }
                    out.clear();
                }
            }
            if warned[0] && !print_unpair_1 {
                break;
            }
            if let Err(c) = advance_one(0, &mut s1, &mut cur1, &mut lno1, seen_unpairable, &mut warned, &mut out, sys) {
                s1.close(sys);
                s2.close(sys);
                return c;
            }
        }
    }

    if (print_unpair_2 || checktail) && cur2.is_some() {
        while let Some(c2) = cur2.as_ref() {
            if print_unpair_2 {
                emit_join(&mut out, None, Some(c2));
                if out.len() >= 4096 {
                    if let Err(code) = write_stdout_checked(sys, program_name, &out, 1) {
                        s1.close(sys);
                        s2.close(sys);
                        return code;
                    }
                    out.clear();
                }
            }
            if warned[1] && !print_unpair_2 {
                break;
            }
            if let Err(c) = advance_one(1, &mut s2, &mut cur2, &mut lno2, seen_unpairable, &mut warned, &mut out, sys) {
                s1.close(sys);
                s2.close(sys);
                return c;
            }
        }
    }

    s1.close(sys);
    s2.close(sys);
    if !out.is_empty() {
        if let Err(code) = write_stdout_checked(sys, program_name, &out, 1) {
            return code;
        }
    }

    if warned[0] || warned[1] {
        emit_stderr(sys, &format_error(program_name, None, b"input is not in sorted order"));
        return 1;
    }
    0
}
