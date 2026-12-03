// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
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
    current_locale, emit_stderr, incomplete_mb_tail, is_posixly_correct, write_stdout_checked,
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
    lo: u64,
    hi: u64,
}

#[inline]
fn cut_range_contains(lo: u64, hi: u64, pos: u64) -> bool {
    pos >= lo && pos <= hi
}

fn normalize_ranges(mut ranges: Vec<Range>, complement: bool) -> Vec<Range> {
    for r in &mut ranges {
        if r.hi == 0 {
            r.hi = u64::MAX;
        }
    }
    ranges.sort_by_key(|r| (r.lo, r.hi));
    let mut merged: Vec<Range> = Vec::with_capacity(ranges.len());
    for r in ranges {
        if let Some(last) = merged.last_mut() {
            let touches = if complement {
                r.lo <= last.hi.saturating_add(1)
            } else {
                r.lo <= last.hi
            };
            if touches {
                if r.hi > last.hi {
                    last.hi = r.hi;
                }
                continue;
            }
        }
        merged.push(r);
    }
    if !complement {
        return merged;
    }
    let mut comp = Vec::new();
    let mut next_lo = 1u64;
    for r in merged {
        if next_lo < r.lo {
            comp.push(Range { lo: next_lo, hi: r.lo - 1 });
        }
        if r.hi == u64::MAX {
            return comp;
        }
        next_lo = r.hi + 1;
    }
    comp.push(Range { lo: next_lo, hi: u64::MAX });
    comp
}

#[inline]
fn is_range_start(ranges: &[Range], pos: u64) -> bool {
    ranges.iter().any(|r| r.lo == pos)
}

fn bytesearch_delim_ok(delim: &[u8], locale: LocaleKind) -> bool {
    match locale {
        LocaleKind::Posix | LocaleKind::Iso88591 => true,
        LocaleKind::Utf8 => delim.is_empty() || delim[0] < 0x80 || scan_mcel(delim, locale).ch.is_some(),
        LocaleKind::EucJp | LocaleKind::Gb18030 => false,
    }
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
    let mut initial = 0u64;
    let mut value = 0u64;
    let mut num_start: Option<usize> = None;

    loop {
        if i < spec.len() && spec[i] == b'-' {
            num_start = None;
            if dash_found {
                return Err(emit_cut_fatal(
                    program_name,
                    if use_pos_msg {
                        b"invalid byte or character range"
                    } else {
                        b"invalid field range"
                    },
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
            num_start = None;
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
                    ranges.push(Range { lo: initial, hi: u64::MAX });
                } else {
                    if lhs_specified && value < initial {
                        return Err(emit_cut_fatal(
                            program_name,
                            b"invalid decreasing range",
                            sys,
                        ));
                    }
                    if value == 0 {
                        return Err(emit_cut_fatal(program_name, numbered_msg, sys));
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
            if num_start.is_none() {
                num_start = Some(i);
            }
            if dash_found {
                rhs_specified = true;
            } else {
                lhs_specified = true;
            }
            let d = u64::from(spec[i] - b'0');
            match value.checked_mul(10).and_then(|v| v.checked_add(d)) {
                Some(next) if next < u64::MAX => value = next,
                _ => {
                    let ns = num_start.unwrap_or(i);
                    let mut ne = ns;
                    while ne < spec.len() && spec[ne].is_ascii_digit() {
                        ne += 1;
                    }
                    let bad_num = &spec[ns..ne];
                    let mut msg = Vec::from(if use_pos_msg {
                        &b"byte/character offset "[..]
                    } else {
                        &b"field number "[..]
                    });
                    msg.extend_from_slice(&quote_locale(bad_num, locale));
                    msg.extend_from_slice(b" is too large");
                    return Err(emit_cut_fatal(program_name, &msg, sys));
                }
            }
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

fn is_pos_selected(ranges: &[Range], pos: u64) -> bool {
    ranges.iter().any(|r| cut_range_contains(r.lo, r.hi, pos))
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
            fields.push(&line[start..pos]);
            while pos < line.len() {
                let (s2, l2) = is_blank_at(&line[pos..]);
                if !s2 {
                    break;
                }
                pos += l2;
            }
            if trimmed && pos >= line.len() {
                return if fields.len() > 1 { Some(fields) } else { None };
            }
            saw_sep = true;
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

fn flush_out_buf(sys: &mut dyn Sys, program_name: &[u8], out: &mut Vec<u8>) -> Result<(), i32> {
    if !out.is_empty() {
        write_stdout_checked(sys, program_name, out, 1)?;
        out.clear();
    }
    Ok(())
}

fn stream_cut_bytes(
    fd: i32,
    is_stdin: bool,
    line_delim: u8,
    ranges: &[Range],
    no_partial: bool,
    chars_mode: bool,
    out_delim: Option<&[u8]>,
    locale: LocaleKind,
    program_name: &[u8],
    sys: &mut dyn Sys,
    out: &mut Vec<u8>,
) -> Result<bool, i32> {
    let mut read_buf = [0u8; 16384];
    let mut carry: Vec<u8> = Vec::new();
    let mut item: u64 = 1;
    let mut emitted_any = false;
    let mut in_line_nonempty = false;

    loop {
        let n = if is_stdin {
            sys.read_stdin(&mut read_buf)
        } else {
            sys.read_fd(fd, &mut read_buf)
        };
        let n_read = match n {
            Ok(k) => k,
            Err(errno) => {
                emit_stderr(sys, &format_error(program_name, Some(errno), b"read error"));
                return Ok(false);
            }
        };
        let eof = n_read == 0;
        if eof && carry.is_empty() {
            if in_line_nonempty {
                out.push(line_delim);
            }
            break;
        }
        let data: Vec<u8> = if carry.is_empty() {
            read_buf[..n_read].to_vec()
        } else {
            let mut v = core::mem::take(&mut carry);
            if !eof {
                v.extend_from_slice(&read_buf[..n_read]);
            }
            v
        };

        let mut i = 0usize;
        while i < data.len() {
            if data[i] == line_delim {
                out.push(line_delim);
                item = 1;
                emitted_any = false;
                in_line_nonempty = false;
                i += 1;
                if out.len() >= 8192 {
                    flush_out_buf(sys, program_name, out)?;
                }
                continue;
            }
            if !chars_mode && !no_partial {
                in_line_nonempty = true;
                if is_pos_selected(ranges, item) {
                    if emitted_any && is_range_start(ranges, item) {
                        if let Some(d) = out_delim {
                            out.extend_from_slice(d);
                        }
                    }
                    out.push(data[i]);
                    emitted_any = true;
                }
                item += 1;
                i += 1;
            } else {
                // Carry only an incomplete multi-byte prefix across reads so short pipe lines stream immediately.
                if !eof
                    && !data[i..].contains(&line_delim)
                    && incomplete_mb_tail(&data[i..], locale) > 0
                {
                    carry.extend_from_slice(&data[i..]);
                    break;
                }
                let stop_rel = data[i..].iter().position(|&b| b == line_delim).unwrap_or(data.len() - i);
                let g = scan_mcel(&data[i..i + stop_rel], locale);
                in_line_nonempty = true;
                if chars_mode {
                    if is_pos_selected(ranges, item) {
                        if emitted_any && is_range_start(ranges, item) {
                            if let Some(d) = out_delim {
                                out.extend_from_slice(d);
                            }
                        }
                        out.extend_from_slice(&data[i..i + g.len]);
                        emitted_any = true;
                    }
                    item += 1;
                } else {
                    let mut first_selected_is_range_start = false;
                    let mut seen_selected = false;
                    let mut suffix_selected = true;
                    for _ in 0..g.len {
                        if is_pos_selected(ranges, item) {
                            if !seen_selected {
                                seen_selected = true;
                                first_selected_is_range_start = is_range_start(ranges, item);
                            }
                        } else if seen_selected {
                            suffix_selected = false;
                        }
                        item += 1;
                    }
                    if seen_selected && suffix_selected {
                        if emitted_any && first_selected_is_range_start {
                            if let Some(d) = out_delim {
                                out.extend_from_slice(d);
                            }
                        }
                        out.extend_from_slice(&data[i..i + g.len]);
                        emitted_any = true;
                    }
                }
                i += g.len;
            }
            if out.len() >= 8192 {
                flush_out_buf(sys, program_name, out)?;
            }
        }

        if !out.is_empty() {
            flush_out_buf(sys, program_name, out)?;
        }
        if eof {
            if in_line_nonempty {
                out.push(line_delim);
            }
            break;
        }
    }
    Ok(true)
}

fn stream_cut_fields_line_delim(
    fd: i32,
    is_stdin: bool,
    line_delim: u8,
    ranges: &[Range],
    effective_out_delim: &[u8],
    only_delimited: bool,
    program_name: &[u8],
    sys: &mut dyn Sys,
    out: &mut Vec<u8>,
) -> Result<bool, i32> {
    let f1_sel = is_pos_selected(ranges, 1);
    let buffer_first_field = only_delimited ^ !f1_sel;
    let mut field_idx: u64 = 1;
    let mut found_any_selected = f1_sel && !buffer_first_field;
    let mut write_field = found_any_selected;
    let mut have_pending_line = false;
    let mut pending_delim = false;
    let mut field1_buf: Vec<u8> = Vec::new();
    let mut read_buf = [0u8; 16384];

    loop {
        let n = if is_stdin {
            sys.read_stdin(&mut read_buf)
        } else {
            sys.read_fd(fd, &mut read_buf)
        };
        let n_read = match n {
            Ok(k) => k,
            Err(errno) => {
                emit_stderr(sys, &format_error(program_name, Some(errno), b"read error"));
                return Ok(false);
            }
        };
        let chunk = &read_buf[..n_read];

        if pending_delim {
            pending_delim = false;
            if n_read == 0 {
                if field_idx == 1 && buffer_first_field {
                    if f1_sel {
                        out.extend_from_slice(&field1_buf);
                        found_any_selected = true;
                        field_idx += 1;
                    }
                    field1_buf.clear();
                }
                if found_any_selected || !only_delimited || field_idx > 1 {
                    out.push(line_delim);
                }
                return Ok(true);
            }
            if field_idx == 1 && buffer_first_field {
                if f1_sel {
                    out.extend_from_slice(&field1_buf);
                    found_any_selected = true;
                }
                field1_buf.clear();
            }
            field_idx += 1;
            write_field = is_pos_selected(ranges, field_idx);
            if write_field {
                if found_any_selected {
                    out.extend_from_slice(effective_out_delim);
                }
                found_any_selected = true;
            }
        }

        if n_read == 0 {
            if have_pending_line {
                if field_idx == 1 && buffer_first_field {
                    if !only_delimited && !field1_buf.is_empty() {
                        out.extend_from_slice(&field1_buf);
                        out.push(line_delim);
                    }
                } else if found_any_selected || !only_delimited || field_idx > 1 {
                    out.push(line_delim);
                }
            }
            return Ok(true);
        }

        let mut i = 0usize;
        while i < chunk.len() {
            if let Some(rel) = chunk[i..].iter().position(|&b| b == line_delim) {
                have_pending_line = true;
                if rel > 0 {
                    if field_idx == 1 && buffer_first_field {
                        field1_buf.extend_from_slice(&chunk[i..i + rel]);
                    } else if write_field {
                        out.extend_from_slice(&chunk[i..i + rel]);
                    }
                }
                i += rel;
                if i + 1 == chunk.len() {
                    pending_delim = true;
                    break;
                }
                i += 1;
                if field_idx == 1 && buffer_first_field {
                    if f1_sel {
                        out.extend_from_slice(&field1_buf);
                        found_any_selected = true;
                    }
                    field1_buf.clear();
                }
                field_idx += 1;
                write_field = is_pos_selected(ranges, field_idx);
                if write_field {
                    if found_any_selected {
                        out.extend_from_slice(effective_out_delim);
                    }
                    found_any_selected = true;
                }
            } else {
                have_pending_line = true;
                if field_idx == 1 && buffer_first_field {
                    field1_buf.extend_from_slice(&chunk[i..]);
                } else if write_field {
                    out.extend_from_slice(&chunk[i..]);
                }
                break;
            }
        }
        if !out.is_empty() {
            flush_out_buf(sys, program_name, out)?;
        }
    }
}

fn emit_cut_fields_line(
    line: &[u8],
    has_delim_nl: bool,
    line_delim: u8,
    ranges: &[Range],
    delim: &[u8],
    whitespace_delim: bool,
    whitespace_trimmed: bool,
    space_out_delim_default: bool,
    out_delim: Option<&[u8]>,
    only_delimited: bool,
    locale: LocaleKind,
    out: &mut Vec<u8>,
) {
    let effective_out_delim = out_delim.unwrap_or(if space_out_delim_default { b" " } else { delim });
    let fields_opt: Option<Vec<&[u8]>> = if whitespace_delim {
        split_whitespace_fields(line, whitespace_trimmed, locale)
    } else if bytesearch_delim_ok(delim, locale) {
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
    } else {
        let mut fields = Vec::new();
        let mut i = 0usize;
        let mut start = 0usize;
        let mut found = false;
        while i < line.len() {
            let g = scan_mcel(&line[i..], locale);
            let step = g.len.max(1);
            if step == delim.len() && &line[i..i + step] == delim {
                found = true;
                fields.push(&line[start..i]);
                i += step;
                start = i;
            } else {
                i += step;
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
            if is_pos_selected(ranges, (idx + 1) as u64) {
                if printed_first {
                    out.extend_from_slice(effective_out_delim);
                }
                out.extend_from_slice(field);
                printed_first = true;
            }
        }
        if has_delim_nl || !line.is_empty() {
            out.push(line_delim);
        }
    } else if !only_delimited {
        out.extend_from_slice(line);
        if has_delim_nl || !line.is_empty() {
            out.push(line_delim);
        }
    }
}

fn stream_cut_fields(
    fd: i32,
    is_stdin: bool,
    line_delim: u8,
    ranges: &[Range],
    delim: &[u8],
    whitespace_delim: bool,
    whitespace_trimmed: bool,
    space_out_delim_default: bool,
    out_delim: Option<&[u8]>,
    only_delimited: bool,
    locale: LocaleKind,
    program_name: &[u8],
    sys: &mut dyn Sys,
    out: &mut Vec<u8>,
) -> Result<bool, i32> {
    let effective_out_delim = out_delim.unwrap_or(if space_out_delim_default { b" " } else { delim });
    let mb_safe = bytesearch_delim_ok(delim, locale);
    if !whitespace_delim && mb_safe && delim.len() == 1 && delim[0] == line_delim {
        return stream_cut_fields_line_delim(
            fd,
            is_stdin,
            line_delim,
            ranges,
            effective_out_delim,
            only_delimited,
            program_name,
            sys,
            out,
        );
    }
    let f1_sel = is_pos_selected(ranges, 1);
    let can_stream_single = !whitespace_delim && mb_safe && (f1_sel != only_delimited);
    let mut read_buf = [0u8; 16384];
    let mut line_buf: Vec<u8> = Vec::new();
    let mut carry: Vec<u8> = Vec::new();
    let mut field_idx: u64 = 1;
    let mut saw_delim_in_line = false;
    let mut printed_any_field = false;
    let mut line_nonempty = false;

    loop {
        let n = if is_stdin {
            sys.read_stdin(&mut read_buf)
        } else {
            sys.read_fd(fd, &mut read_buf)
        };
        let n_read = match n {
            Ok(k) => k,
            Err(errno) => {
                emit_stderr(sys, &format_error(program_name, Some(errno), b"read error"));
                return Ok(false);
            }
        };
        let eof = n_read == 0;

        if !can_stream_single {
            if !eof {
                line_buf.extend_from_slice(&read_buf[..n_read]);
            }
            let mut pos = 0usize;
            while pos < line_buf.len() {
                if let Some(rel) = line_buf[pos..].iter().position(|&b| b == line_delim) {
                    emit_cut_fields_line(
                        &line_buf[pos..pos + rel],
                        true,
                        line_delim,
                        ranges,
                        delim,
                        whitespace_delim,
                        whitespace_trimmed,
                        space_out_delim_default,
                        out_delim,
                        only_delimited,
                        locale,
                        out,
                    );
                    pos += rel + 1;
                    if out.len() >= 8192 {
                        flush_out_buf(sys, program_name, out)?;
                    }
                } else {
                    break;
                }
            }
            if pos > 0 {
                line_buf.drain(..pos);
            }
            if !out.is_empty() {
                flush_out_buf(sys, program_name, out)?;
            }
            if eof {
                if !line_buf.is_empty() {
                    emit_cut_fields_line(
                        &line_buf,
                        false,
                        line_delim,
                        ranges,
                        delim,
                        whitespace_delim,
                        whitespace_trimmed,
                        space_out_delim_default,
                        out_delim,
                        only_delimited,
                        locale,
                        out,
                    );
                }
                break;
            }
            continue;
        }

        // O(1)-memory field streaming path (`cut -f1` and `cut -s -f2`, including `/dev/zero`).
        if eof && carry.is_empty() {
            if line_nonempty && (saw_delim_in_line || !only_delimited) {
                out.push(line_delim);
            }
            break;
        }
        let data: Vec<u8> = if carry.is_empty() {
            read_buf[..n_read].to_vec()
        } else {
            let mut v = core::mem::take(&mut carry);
            if !eof {
                v.extend_from_slice(&read_buf[..n_read]);
            }
            v
        };

        let mut i = 0usize;
        while i < data.len() {
            if data[i] == line_delim {
                if saw_delim_in_line || !only_delimited {
                    out.push(line_delim);
                }
                field_idx = 1;
                saw_delim_in_line = false;
                printed_any_field = false;
                line_nonempty = false;
                i += 1;
                if out.len() >= 8192 {
                    flush_out_buf(sys, program_name, out)?;
                }
                continue;
            }
            if delim.len() > 1 && !eof && data.len() - i < delim.len() && !data[i..].contains(&line_delim) {
                carry.extend_from_slice(&data[i..]);
                break;
            }
            if !delim.is_empty() && i + delim.len() <= data.len() && &data[i..i + delim.len()] == delim {
                saw_delim_in_line = true;
                line_nonempty = true;
                if is_pos_selected(ranges, field_idx) {
                    printed_any_field = true;
                }
                field_idx += 1;
                if is_pos_selected(ranges, field_idx) && printed_any_field {
                    out.extend_from_slice(effective_out_delim);
                }
                i += delim.len();
                continue;
            }
            line_nonempty = true;
            let cur_sel = is_pos_selected(ranges, field_idx);
            if cur_sel {
                printed_any_field = true;
                out.push(data[i]);
            }
            i += 1;
            if out.len() >= 8192 {
                flush_out_buf(sys, program_name, out)?;
            }
        }
        if !out.is_empty() {
            flush_out_buf(sys, program_name, out)?;
        }
        if eof {
            if line_nonempty && (saw_delim_in_line || !only_delimited) {
                out.push(line_delim);
            }
            break;
        }
    }
    Ok(true)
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
    let mut space_out_delim_default = false;
    let mut only_delimited = false;
    let mut no_partial = false;
    let mut whitespace_delim = false;
    let mut explicit_w_opt = false;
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
                    space_out_delim_default = true;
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
                x if x == b'O' as i32 => {
                    let od = arg.unwrap_or_default();
                    out_delim = Some(if od.is_empty() { b"\0".as_slice() } else { od });
                }
                x if x == b's' as i32 => only_delimited = true,
                x if x == b'w' as i32 => {
                    whitespace_delim = true;
                    explicit_w_opt = true;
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

    if (delim_given || whitespace_delim) && mode != CutMode::Fields {
        return emit_cut_fatal(
            program_name,
            b"an input delimiter makes sense\n\tonly when operating on fields",
            sys,
        );
    }
    if delim_given && explicit_w_opt {
        return emit_cut_fatal(
            program_name,
            b"-d and -w are mutually exclusive",
            sys,
        );
    }
    if delim_given && !explicit_w_opt {
        whitespace_delim = false;
    }
    if only_delimited && mode != CutMode::Fields {
        return emit_cut_fatal(
            program_name,
            b"suppressing non-delimited lines makes sense\n\tonly when operating on fields",
            sys,
        );
    }

    let raw_ranges = match parse_range_list(
        list_spec.unwrap_or_default(),
        mode != CutMode::Fields,
        program_name,
        locale,
        sys,
    ) {
        Ok(r) => r,
        Err(code) => return code,
    };
    let ranges = normalize_ranges(raw_ranges, complement);

    let line_delim = if zero_terminated { 0u8 } else { b'\n' };
    let files: Vec<&[u8]> = if parsed.operands.is_empty() {
        alloc::vec![b"-".as_slice()]
    } else {
        parsed.operands
    };

    let mut out = Vec::new();
    let mut ok = true;
    for f in files {
        let is_stdin = f == b"-";
        let fd = if is_stdin {
            0
        } else {
            match sys.open_file_read(f) {
                Ok(fd) => fd,
                Err(errno) => {
                    emit_stderr(
                        sys,
                        &format_error(program_name, Some(errno), &quote_shell_escape_colon(f, locale)),
                    );
                    ok = false;
                    continue;
                }
            }
        };
        let res = match mode {
            CutMode::Bytes | CutMode::Chars => stream_cut_bytes(
                fd,
                is_stdin,
                line_delim,
                &ranges,
                no_partial,
                mode == CutMode::Chars,
                out_delim,
                locale,
                program_name,
                sys,
                &mut out,
            ),
            CutMode::Fields => stream_cut_fields(
                fd,
                is_stdin,
                line_delim,
                &ranges,
                &delim,
                whitespace_delim,
                whitespace_trimmed,
                space_out_delim_default,
                out_delim,
                only_delimited,
                locale,
                program_name,
                sys,
                &mut out,
            ),
        };
        if !is_stdin {
            let _ = sys.close_fd(fd);
        }
        match res {
            Ok(file_ok) => ok &= file_ok,
            Err(code) => return code,
        }
    }

    if let Err(code) = flush_out_buf(sys, program_name, &mut out) {
        return code;
    }
    i32::from(!ok)
}
