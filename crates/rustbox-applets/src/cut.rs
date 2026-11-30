// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::basenc_codec::cut_range_contains;
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info, append_try_help,
    format_error, format_version,
};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::locale::LocaleKind;
use rustbox_core::mcel::scan_mcel;
use rustbox_core::quote::{quote_locale, quote_shell_escape_colon};
use rustbox_sys::Sys;

use crate::common::{
    current_locale, emit_stderr, is_posixly_correct, read_input_or_stdin, write_stdout_checked,
};

const COMPLEMENT_VAL: i32 = 256;

const SPECS: [OptSpec<'static>; 11] = [
    OptSpec { long: "bytes", short: Some(b'b'), arg_kind: OptArgKind::Required, val: b'b' as i32 },
    OptSpec { long: "characters", short: Some(b'c'), arg_kind: OptArgKind::Required, val: b'c' as i32 },
    OptSpec { long: "complement", short: None, arg_kind: OptArgKind::None, val: COMPLEMENT_VAL },
    OptSpec { long: "delimiter", short: Some(b'd'), arg_kind: OptArgKind::Required, val: b'd' as i32 },
    OptSpec { long: "fields", short: Some(b'f'), arg_kind: OptArgKind::Required, val: b'f' as i32 },
    OptSpec { long: "", short: Some(b'F'), arg_kind: OptArgKind::Required, val: b'F' as i32 },
    OptSpec { long: "no-partial", short: Some(b'n'), arg_kind: OptArgKind::None, val: b'n' as i32 },
    OptSpec { long: "output-delimiter", short: Some(b'O'), arg_kind: OptArgKind::Required, val: b'O' as i32 },
    OptSpec { long: "only-delimited", short: Some(b's'), arg_kind: OptArgKind::None, val: b's' as i32 },
    OptSpec { long: "whitespace-delimited", short: Some(b'w'), arg_kind: OptArgKind::Optional, val: b'w' as i32 },
    OptSpec { long: "zero-terminated", short: Some(b'z'), arg_kind: OptArgKind::None, val: b'z' as i32 },
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum CutMode {
    Bytes,
    Chars,
    Fields,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Range {
    lo: usize,
    hi: usize, // 0 means unbounded (to end of line)
}

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " OPTION... [FILE]...\n",
            "Print selected parts of lines from each FILE to standard output.\n\n",
            "With no FILE, or when FILE is -, read standard input.\n\n",
            "Mandatory arguments to long options are mandatory for short options too.\n",
            "  -b, --bytes=LIST\n",
            "         select only these byte positions\n",
            "  -c, --characters=LIST\n",
            "         select only these character positions\n",
            "      --complement\n",
            "         complement the set of selected bytes, characters or fields\n",
            "  -d, --delimiter=DELIM\n",
            "         use DELIM instead of TAB for field delimiter\n",
            "  -f, --fields=LIST\n",
            "         select only these fields;  also print any line that contains\n",
            "         no delimiter character, unless the -s option is specified\n",
            "  -F LIST\n",
            "         like -f, but also implies -w and -O ' '\n",
            "  -n, --no-partial\n",
            "         with -b, don't output partial multi-byte characters\n",
            "  -O, --output-delimiter=STRING\n",
            "         use STRING as the output delimiter;\n",
            "         the default is to use the input delimiter\n",
            "  -s, --only-delimited\n",
            "         do not print lines not containing delimiters\n",
            "  -w, --whitespace-delimited[=trimmed]\n",
            "         use a run of blank characters as the field delimiter;\n",
            "         with 'trimmed', ignore leading and trailing blanks\n",
            "  -z, --zero-terminated\n",
            "         line delimiter is NUL, not newline\n",
        )
        .as_bytes(),
    );
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    out.extend_from_slice(
        concat!(
            "\nUse one, and only one of -b, -c, -f or -F.  Each LIST is made up of one\n",
            "range, or many ranges separated by commas.  Selected input is written\n",
            "in the same order that it is read, and is written exactly once.\n",
            "Each range is one of:\n\n",
            "  N     N'th byte, character or field, counted from 1\n",
            "  N-    from N'th byte, character or field, to end of line\n",
            "  N-M   from N'th to M'th (included) byte, character or field\n",
            "  -M    from first to M'th (included) byte, character or field\n",
        )
        .as_bytes(),
    );
    append_ancillary_info(&mut out, "cut");
    out
}

fn emit_cut_fatal(program_name: &[u8], msg: &[u8], sys: &mut dyn Sys) -> i32 {
    let mut err = format_error(program_name, None, msg);
    append_try_help(&mut err, program_name);
    emit_stderr(sys, &err);
    1
}

fn parse_range_list(
    spec: &[u8],
    use_pos_msg: bool,
    program_name: &[u8],
    locale: LocaleKind,
    sys: &mut dyn Sys,
) -> Result<Vec<Range>, i32> {
    let numbered_msg = if use_pos_msg {
        &b"byte/character positions are numbered from 1"[..]
    } else {
        &b"fields are numbered from 1"[..]
    };
    let mut ranges = Vec::new();
    let mut i = 0usize;
    let mut dash_found = false;
    let mut lhs_specified = false;
    let mut rhs_specified = false;
    let mut initial = 0usize;
    let mut value = 0usize;

    loop {
        if i < spec.len() && spec[i] == b'-' {
            if dash_found {
                return Err(emit_cut_fatal(
                    program_name,
                    b"invalid byte, character or field list",
                    sys,
                ));
            }
            dash_found = true;
            i += 1;
            if lhs_specified && value == 0 {
                return Err(emit_cut_fatal(program_name, numbered_msg, sys));
            }
            initial = if lhs_specified { value } else { 1 };
            value = 0;
        } else if i == spec.len() || spec[i] == b',' || spec[i].is_ascii_whitespace() {
            if dash_found {
                dash_found = false;
                if !lhs_specified && !rhs_specified {
                    return Err(emit_cut_fatal(
                        program_name,
                        b"invalid range with no endpoint: -",
                        sys,
                    ));
                }
                if !rhs_specified {
                    ranges.push(Range { lo: initial, hi: 0 });
                } else {
                    if value == 0 {
                        return Err(emit_cut_fatal(program_name, numbered_msg, sys));
                    }
                    if value < initial {
                        return Err(emit_cut_fatal(
                            program_name,
                            b"invalid decreasing range",
                            sys,
                        ));
                    }
                    ranges.push(Range { lo: initial, hi: value });
                }
                value = 0;
            } else {
                if value == 0 {
                    return Err(emit_cut_fatal(program_name, numbered_msg, sys));
                }
                ranges.push(Range { lo: value, hi: value });
                value = 0;
            }
            if i == spec.len() {
                break;
            }
            i += 1;
            lhs_specified = false;
            rhs_specified = false;
        } else if spec[i].is_ascii_digit() {
            if dash_found {
                rhs_specified = true;
            } else {
                lhs_specified = true;
            }
            value = value
                .saturating_mul(10)
                .saturating_add(usize::from(spec[i] - b'0'));
            i += 1;
        } else {
            let mut msg = Vec::from(if use_pos_msg {
                &b"invalid byte/character position "[..]
            } else {
                &b"invalid field value "[..]
            });
            msg.extend_from_slice(&quote_locale(&spec[i..], locale));
            return Err(emit_cut_fatal(program_name, &msg, sys));
        }
    }

    if ranges.is_empty() {
        return Err(emit_cut_fatal(program_name, numbered_msg, sys));
    }
    Ok(ranges)
}

fn is_pos_selected(ranges: &[Range], pos: usize, complement: bool) -> bool {
    let in_any = ranges
        .iter()
        .any(|r| cut_range_contains(r.lo, r.hi, pos));
    if complement { !in_any } else { in_any }
}

fn split_whitespace_fields<'a>(line: &'a [u8], trimmed: bool, locale: LocaleKind) -> Option<Vec<&'a [u8]>> {
    let mut fields = Vec::new();
    let mut pos = 0usize;
    let is_blank_at = |s: &[u8]| -> (bool, usize) {
        let g = scan_mcel(s, locale);
        (g.is_sep, g.len)
    };
    if trimmed {
        while pos < line.len() {
            let (sep, len) = is_blank_at(&line[pos..]);
            if !sep {
                break;
            }
            pos += len;
        }
        if pos >= line.len() {
            return Some(alloc::vec![&b""[..]]);
        }
    }
    let mut start = pos;
    let mut saw_sep = false;
    while pos < line.len() {
        let (sep, len) = is_blank_at(&line[pos..]);
        if sep {
            saw_sep = true;
            fields.push(&line[start..pos]);
            while pos < line.len() {
                let (s2, l2) = is_blank_at(&line[pos..]);
                if !s2 {
                    break;
                }
                pos += l2;
            }
            if trimmed && pos >= line.len() {
                return Some(fields);
            }
            start = pos;
        } else {
            pos += len;
        }
    }
    if !saw_sep {
        return None;
    }
    fields.push(&line[start..]);
    Some(fields)
}

fn cut_bytes_data(
    data: &[u8],
    line_delim: u8,
    ranges: &[Range],
    complement: bool,
    no_partial: bool,
    chars_mode: bool,
    out_delim: Option<&[u8]>,
    locale: LocaleKind,
    out: &mut Vec<u8>,
) {
    let mut pos = 0usize;
    while pos < data.len() {
        let end = data[pos..]
            .iter()
            .position(|&b| b == line_delim)
            .map_or(data.len(), |off| pos + off);
        let has_delim = end < data.len();
        let line = &data[pos..end];
        let mut last_selected = false;
        let mut emitted_any = false;
        if chars_mode {
            let mut idx = 0usize;
            let mut item = 1usize;
            while idx < line.len() {
                let g = scan_mcel(&line[idx..], locale);
                let sel = is_pos_selected(ranges, item, complement);
                if sel {
                    if emitted_any && !last_selected {
                        if let Some(d) = out_delim {
                            out.extend_from_slice(d);
                        }
                    }
                    out.extend_from_slice(&line[idx..idx + g.len]);
                    emitted_any = true;
                }
                last_selected = sel;
                idx += g.len;
                item += 1;
            }
        } else if no_partial {
            let mut idx = 0usize;
            while idx < line.len() {
                let g = scan_mcel(&line[idx..], locale);
                let start_item = idx + 1;
                let end_item = idx + g.len;
                let all_sel = (start_item..=end_item).all(|p| is_pos_selected(ranges, p, complement));
                if all_sel {
                    if emitted_any && !last_selected {
                        if let Some(d) = out_delim {
                            out.extend_from_slice(d);
                        }
                    }
                    out.extend_from_slice(&line[idx..idx + g.len]);
                    emitted_any = true;
                }
                last_selected = all_sel;
                idx += g.len;
            }
        } else {
            for (idx, &b) in line.iter().enumerate() {
                let sel = is_pos_selected(ranges, idx + 1, complement);
                if sel {
                    if emitted_any && !last_selected {
                        if let Some(d) = out_delim {
                            out.extend_from_slice(d);
                        }
                    }
                    out.push(b);
                    emitted_any = true;
                }
                last_selected = sel;
            }
        }
        if has_delim || !line.is_empty() {
            out.push(line_delim);
        }
        pos = if has_delim { end + 1 } else { data.len() };
    }
}

fn cut_fields_data(
    data: &[u8],
    line_delim: u8,
    ranges: &[Range],
    complement: bool,
    delim: &[u8],
    whitespace_delim: bool,
    whitespace_trimmed: bool,
    out_delim: Option<&[u8]>,
    only_delimited: bool,
    locale: LocaleKind,
    out: &mut Vec<u8>,
) {
    let effective_out_delim = out_delim.unwrap_or(if whitespace_delim { b" " } else { delim });
    let mut pos = 0usize;
    while pos < data.len() {
        let end = data[pos..]
            .iter()
            .position(|&b| b == line_delim)
            .map_or(data.len(), |off| pos + off);
        let has_delim = end < data.len();
        let line = &data[pos..end];
        let fields_opt: Option<Vec<&[u8]>> = if whitespace_delim {
            split_whitespace_fields(line, whitespace_trimmed, locale)
        } else {
            let mut fields = Vec::new();
            let mut i = 0usize;
            let mut start = 0usize;
            let mut found = false;
            while i + delim.len() <= line.len() {
                if &line[i..i + delim.len()] == delim {
                    found = true;
                    fields.push(&line[start..i]);
                    i += delim.len();
                    start = i;
                } else {
                    i += 1;
                }
            }
            if !found {
                None
            } else {
                fields.push(&line[start..]);
                Some(fields)
            }
        };

        if let Some(fields) = fields_opt {
            let mut printed_first = false;
            for (idx, field) in fields.iter().enumerate() {
                if is_pos_selected(ranges, idx + 1, complement) {
                    if printed_first {
                        out.extend_from_slice(effective_out_delim);
                    }
                    out.extend_from_slice(field);
                    printed_first = true;
                }
            }
            if has_delim || !line.is_empty() {
                out.push(line_delim);
            }
        } else if !only_delimited {
            out.extend_from_slice(line);
            if has_delim || !line.is_empty() {
                out.push(line_delim);
            }
        }
        pos = if has_delim { end + 1 } else { data.len() };
    }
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

    let mut mode: Option<CutMode> = None;
    let mut list_spec: Option<&[u8]> = None;
    let mut complement = false;
    let mut delim: Vec<u8> = alloc::vec![b'\t'];
    let mut delim_given = false;
    let mut out_delim: Option<&[u8]> = None;
    let mut only_delimited = false;
    let mut no_partial = false;
    let mut whitespace_delim = false;
    let mut whitespace_trimmed = false;
    let mut zero_terminated = false;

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
                let text = format_version(
                    "cut",
                    &["David M. Ihnat", "David MacKenzie", "Jim Meyering"],
                );
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Option { val, arg } => match val {
                x if x == b'b' as i32 => {
                    if mode.is_some() {
                        return emit_cut_fatal(
                            program_name,
                            b"only one list may be specified",
                            sys,
                        );
                    }
                    mode = Some(CutMode::Bytes);
                    list_spec = arg;
                }
                x if x == b'c' as i32 => {
                    if mode.is_some() {
                        return emit_cut_fatal(
                            program_name,
                            b"only one list may be specified",
                            sys,
                        );
                    }
                    mode = Some(CutMode::Chars);
                    list_spec = arg;
                }
                x if x == b'f' as i32 => {
                    if mode.is_some() {
                        return emit_cut_fatal(
                            program_name,
                            b"only one list may be specified",
                            sys,
                        );
                    }
                    mode = Some(CutMode::Fields);
                    list_spec = arg;
                }
                x if x == b'F' as i32 => {
                    if mode.is_some() {
                        return emit_cut_fatal(
                            program_name,
                            b"only one list may be specified",
                            sys,
                        );
                    }
                    mode = Some(CutMode::Fields);
                    list_spec = arg;
                    whitespace_delim = true;
                    if out_delim.is_none() {
                        out_delim = Some(b" ");
                    }
                }
                COMPLEMENT_VAL => complement = true,
                x if x == b'd' as i32 => {
                    let d = arg.unwrap_or_default();
                    let char_len = if d.is_empty() { 0 } else { scan_mcel(d, locale).len };
                    if !d.is_empty() && char_len != d.len() {
                        return emit_cut_fatal(
                            program_name,
                            b"the delimiter must be a single character",
                            sys,
                        );
                    }
                    delim = if d.is_empty() { alloc::vec![0u8] } else { d.to_vec() };
                    delim_given = true;
                }
                x if x == b'n' as i32 => no_partial = true,
                x if x == b'O' as i32 => out_delim = Some(arg.unwrap_or_default()),
                x if x == b's' as i32 => only_delimited = true,
                x if x == b'w' as i32 => {
                    whitespace_delim = true;
                    if let Some(a) = arg {
                        if a == b"trimmed" {
                            whitespace_trimmed = true;
                        } else {
                            let mut msg = Vec::from(&b"invalid argument "[..]);
                            msg.extend_from_slice(&quote_locale(a, locale));
                            msg.extend_from_slice(b" for '--whitespace-delimited'");
                            return emit_cut_fatal(program_name, &msg, sys);
                        }
                    }
                }
                x if x == b'z' as i32 => zero_terminated = true,
                _ => {}
            },
        }
    }

    let Some(mode) = mode else {
        return emit_cut_fatal(
            program_name,
            b"you must specify a list of bytes, characters, or fields",
            sys,
        );
    };

    if delim_given && mode != CutMode::Fields {
        return emit_cut_fatal(
            program_name,
            b"an input delimiter may be specified only when operating on fields",
            sys,
        );
    }
    if delim_given && whitespace_delim {
        return emit_cut_fatal(
            program_name,
            b"actions -d and -w are mutually exclusive",
            sys,
        );
    }
    if only_delimited && mode != CutMode::Fields {
        return emit_cut_fatal(
            program_name,
            b"suppressing non-delimited lines makes sense\n\tonly when operating on fields",
            sys,
        );
    }

    let ranges = match parse_range_list(
        list_spec.unwrap_or_default(),
        mode != CutMode::Fields,
        program_name,
        locale,
        sys,
    ) {
        Ok(r) => r,
        Err(code) => return code,
    };

    let line_delim = if zero_terminated { 0u8 } else { b'\n' };
    let files: Vec<&[u8]> = if parsed.operands.is_empty() {
        alloc::vec![b"-".as_slice()]
    } else {
        parsed.operands
    };

    let mut out = Vec::new();
    let mut ok = true;
    for f in files {
        let data = match read_input_or_stdin(f, sys) {
            Ok(d) => d,
            Err(errno) => {
                emit_stderr(
                    sys,
                    &format_error(program_name, Some(errno), &quote_shell_escape_colon(f, locale)),
                );
                ok = false;
                continue;
            }
        };
        match mode {
            CutMode::Bytes | CutMode::Chars => {
                cut_bytes_data(
                    &data,
                    line_delim,
                    &ranges,
                    complement,
                    no_partial,
                    mode == CutMode::Chars,
                    out_delim,
                    locale,
                    &mut out,
                );
            }
            CutMode::Fields => {
                cut_fields_data(
                    &data,
                    line_delim,
                    &ranges,
                    complement,
                    &delim,
                    whitespace_delim,
                    whitespace_trimmed,
                    out_delim,
                    only_delimited,
                    locale,
                    &mut out,
                );
            }
        }
    }

    if !out.is_empty() {
        if let Err(code) = write_stdout_checked(sys, program_name, &out, 1) {
            return code;
        }
    }
    i32::from(!ok)
}
