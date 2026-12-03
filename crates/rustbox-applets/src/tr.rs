// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info,
    format_error, format_extra_operand, format_missing_operand, format_missing_operand_after,
    format_version,
};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::locale::LocaleKind;
use rustbox_core::quote::quote_locale;
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, write_stdout_checked};

const SPECS: [OptSpec<'static>; 6] = [
    OptSpec { long: "complement", short: Some(b'c'), arg_kind: OptArgKind::None, val: b'c' as i32 },
    OptSpec { long: "", short: Some(b'C'), arg_kind: OptArgKind::None, val: b'c' as i32 },
    OptSpec { long: "delete", short: Some(b'd'), arg_kind: OptArgKind::None, val: b'd' as i32 },
    OptSpec { long: "squeeze-repeats", short: Some(b's'), arg_kind: OptArgKind::None, val: b's' as i32 },
    OptSpec { long: "truncate-set1", short: Some(b't'), arg_kind: OptArgKind::None, val: b't' as i32 },
    OptSpec { long: "", short: None, arg_kind: OptArgKind::None, val: 0 },
];

const REAL_SPECS: [OptSpec<'static>; 6] = [
    OptSpec { long: "", short: Some(b'A'), arg_kind: OptArgKind::None, val: b'A' as i32 },
    OptSpec { long: "complement", short: Some(b'c'), arg_kind: OptArgKind::None, val: b'c' as i32 },
    OptSpec { long: "", short: Some(b'C'), arg_kind: OptArgKind::None, val: b'c' as i32 },
    OptSpec { long: "delete", short: Some(b'd'), arg_kind: OptArgKind::None, val: b'd' as i32 },
    OptSpec { long: "squeeze-repeats", short: Some(b's'), arg_kind: OptArgKind::None, val: b's' as i32 },
    OptSpec { long: "truncate-set1", short: Some(b't'), arg_kind: OptArgKind::None, val: b't' as i32 },
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum CharClass {
    Alnum,
    Alpha,
    Blank,
    Cntrl,
    Digit,
    Graph,
    Lower,
    Print,
    Punct,
    Space,
    Upper,
    Xdigit,
}

#[derive(Clone, Copy)]
enum SetItem {
    Byte(u8),
    Class(CharClass),
    RepeatWild(u8),
}

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " [OPTION]... STRING1 [STRING2]\n",
            "Translate, squeeze, and/or delete characters from standard input,\n",
            "writing to standard output.  STRING1 and STRING2 specify arrays of\n",
            "characters ARRAY1 and ARRAY2 that control the action.\n\n",
            "  -c, -C, --complement\n",
            "         use the complement of ARRAY1\n",
            "  -d, --delete\n",
            "         delete characters in ARRAY1, do not translate\n",
            "  -s, --squeeze-repeats\n",
            "         replace each sequence of a repeated character\n",
            "         that is listed in the last specified ARRAY,\n",
            "         with a single occurrence of that character\n",
            "  -t, --truncate-set1\n",
            "         first truncate ARRAY1 to length of ARRAY2\n",
        )
        .as_bytes(),
    );
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    out.extend_from_slice(
        concat!(
            "\nARRAYs are specified as strings of characters.  Most represent themselves.\n",
            "Interpreted sequences are:\n\n",
            "  \\NNN            character with octal value NNN (1 to 3 octal digits)\n",
            "  \\\\              backslash\n",
            "  \\a              audible BEL\n",
            "  \\b              backspace\n",
            "  \\f              form feed\n",
            "  \\n              new line\n",
            "  \\r              return\n",
            "  \\t              horizontal tab\n",
            "  \\v              vertical tab\n",
            "  CHAR1-CHAR2     all characters from CHAR1 to CHAR2 in ascending order\n",
            "  [CHAR*]         in ARRAY2, copies of CHAR until length of ARRAY1\n",
            "  [CHAR*REPEAT]   REPEAT copies of CHAR, REPEAT octal if starting with 0\n",
            "  [:alnum:]       all letters and digits\n",
            "  [:alpha:]       all letters\n",
            "  [:blank:]       all horizontal whitespace\n",
            "  [:cntrl:]       all control characters\n",
            "  [:digit:]       all digits\n",
            "  [:graph:]       all printable characters, not including space\n",
            "  [:lower:]       all lower case letters\n",
            "  [:print:]       all printable characters, including space\n",
            "  [:punct:]       all punctuation characters\n",
            "  [:space:]       all horizontal or vertical whitespace\n",
            "  [:upper:]       all upper case letters\n",
            "  [:xdigit:]      all hexadecimal digits\n",
            "  [=CHAR=]        all characters which are equivalent to CHAR\n\n",
            "Translation occurs if -d is not given and both STRING1 and STRING2 appear.\n",
            "-t is only significant when translating.  ARRAY2 is extended to length of\n",
            "ARRAY1 by repeating its last character as necessary.  Excess characters\n",
            "of ARRAY2 are ignored.  Character classes expand in unspecified order;\n",
            "while translating, '[:lower:]' and '[:upper:]' may be used in pairs to\n",
            "specify case conversion.  Squeezing occurs after translation or deletion.\n",
            "Arguments like '[...]' should be quoted, to avoid potential shell globbing.\n",
        )
        .as_bytes(),
    );
    append_ancillary_info(&mut out, "tr");
    out
}

fn in_class(b: u8, cls: CharClass, _locale: LocaleKind) -> bool {
    match cls {
        CharClass::Alnum => b.is_ascii_alphanumeric(),
        CharClass::Alpha => b.is_ascii_alphabetic(),
        CharClass::Blank => b == b' ' || b == b'\t',
        CharClass::Cntrl => b.is_ascii_control(),
        CharClass::Digit => b.is_ascii_digit(),
        CharClass::Graph => b.is_ascii_graphic(),
        CharClass::Lower => b.is_ascii_lowercase(),
        CharClass::Print => (0x20..=0x7e).contains(&b),
        CharClass::Punct => b.is_ascii_punctuation(),
        CharClass::Space => matches!(b, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r'),
        CharClass::Upper => b.is_ascii_uppercase(),
        CharClass::Xdigit => b.is_ascii_hexdigit(),
    }
}

fn parse_escaped_byte(s: &[u8], idx: &mut usize) -> u8 {
    let i = *idx;
    if i + 1 >= s.len() {
        *idx += 1;
        return b'\\';
    }
    let next = s[i + 1];
    match next {
        b'a' => { *idx += 2; 7 }
        b'b' => { *idx += 2; 8 }
        b'f' => { *idx += 2; 12 }
        b'n' => { *idx += 2; b'\n' }
        b'r' => { *idx += 2; b'\r' }
        b't' => { *idx += 2; b'\t' }
        b'v' => { *idx += 2; 11 }
        b'\\' => { *idx += 2; b'\\' }
        b'0'..=b'7' => {
            let mut val = u16::from(next - b'0');
            let mut adv = 2usize;
            while adv < 4 && i + adv < s.len() && (b'0'..=b'7').contains(&s[i + adv]) {
                let next_val = val * 8 + u16::from(s[i + adv] - b'0');
                if next_val > 255 {
                    break;
                }
                val = next_val;
                adv += 1;
            }
            *idx += adv;
            val as u8
        }
        other => {
            *idx += 2;
            other
        }
    }
}

fn parse_set(
    s: &[u8],
    is_set2: bool,
    program_name: &[u8],
    locale: LocaleKind,
    sys: &mut dyn Sys,
) -> Result<Vec<SetItem>, i32> {
    let mut tokens: Vec<(u8, bool)> = Vec::new(); // (byte, is_escaped)
    let mut items: Vec<SetItem> = Vec::new();
    let mut i = 0usize;

    let unescape_one = |s: &[u8], idx: &mut usize| -> u8 {
        if s[*idx] == b'\\' {
            parse_escaped_byte(s, idx)
        } else {
            let b = s[*idx];
            *idx += 1;
            b
        }
    };

    while i < s.len() {
        if s[i] == b'[' {
            if s.get(i + 1) == Some(&b':') {
                if let Some(end_rel) = s[i + 2..].windows(2).position(|w| w == b":]") {
                    let name = &s[i + 2..i + 2 + end_rel];
                    let cls = match name {
                        b"alnum" => CharClass::Alnum,
                        b"alpha" => CharClass::Alpha,
                        b"blank" => CharClass::Blank,
                        b"cntrl" => CharClass::Cntrl,
                        b"digit" => CharClass::Digit,
                        b"graph" => CharClass::Graph,
                        b"lower" => CharClass::Lower,
                        b"print" => CharClass::Print,
                        b"punct" => CharClass::Punct,
                        b"space" => CharClass::Space,
                        b"upper" => CharClass::Upper,
                        b"xdigit" => CharClass::Xdigit,
                        _ => {
                            let mut msg = Vec::from(&b"invalid character class "[..]);
                            msg.extend_from_slice(&quote_locale(name, locale));
                            emit_stderr(sys, &format_error(program_name, None, &msg));
                            return Err(1);
                        }
                    };
                    items.push(SetItem::Class(cls));
                    i = i + 2 + end_rel + 2;
                    continue;
                }
            } else if s.get(i + 1) == Some(&b'=') {
                if let Some(end_rel) = s[i + 2..].windows(2).position(|w| w == b"=]") {
                    let inner = &s[i + 2..i + 2 + end_rel];
                    if inner.len() == 1 {
                        items.push(SetItem::Byte(inner[0]));
                        i = i + 2 + end_rel + 2;
                        continue;
                    }
                }
            } else if i + 2 < s.len() {
                // Check `[c*]` or `[c*repeat]`
                let mut k = i + 1;
                let ch = unescape_one(s, &mut k);
                if s.get(k) == Some(&b'*') {
                    if let Some(close_rel) = s[k + 1..].iter().position(|&b| b == b']') {
                        let rep_s = &s[k + 1..k + 1 + close_rel];
                        if rep_s.is_empty() {
                            if !is_set2 {
                                emit_stderr(
                                    sys,
                                    &format_error(
                                        program_name,
                                        None,
                                        b"the [c*] repeat construct may not appear in string1",
                                    ),
                                );
                                return Err(1);
                            }
                            items.push(SetItem::RepeatWild(ch));
                        } else {
                            let radix = if rep_s.starts_with(b"0") { 8 } else { 10 };
                            let mut count = 0usize;
                            for &d in rep_s {
                                let digit = match d {
                                    b'0'..=b'9' => d - b'0',
                                    _ => {
                                        let mut msg = Vec::from(&b"invalid repeat count "[..]);
                                        msg.extend_from_slice(&quote_locale(rep_s, locale));
                                        msg.extend_from_slice(b" in [c*n] construct");
                                        emit_stderr(sys, &format_error(program_name, None, &msg));
                                        return Err(1);
                                    }
                                };
                                if usize::from(digit) >= radix {
                                    let mut msg = Vec::from(&b"invalid repeat count "[..]);
                                    msg.extend_from_slice(&quote_locale(rep_s, locale));
                                    msg.extend_from_slice(b" in [c*n] construct");
                                    emit_stderr(sys, &format_error(program_name, None, &msg));
                                    return Err(1);
                                }
                                count = count.saturating_mul(radix).saturating_add(usize::from(digit));
                            }
                            if count == 0 {
                                if !is_set2 {
                                    emit_stderr(
                                        sys,
                                        &format_error(
                                            program_name,
                                            None,
                                            b"the [c*] repeat construct may not appear in string1",
                                        ),
                                    );
                                    return Err(1);
                                }
                                items.push(SetItem::RepeatWild(ch));
                            } else {
                                for _ in 0..count {
                                    items.push(SetItem::Byte(ch));
                                }
                            }
                        }
                        i = k + 1 + close_rel + 1;
                        continue;
                    }
                }
            }
        }
        let b = unescape_one(s, &mut i);
        // Check range b1-b2
        if i + 1 < s.len() && s[i] == b'-' {
            i += 1;
            let b2 = unescape_one(s, &mut i);
            if b > b2 {
                emit_stderr(
                    sys,
                    &format_error(
                        program_name,
                        None,
                        b"range-endpoints are in reverse collating sequence order",
                    ),
                );
                return Err(1);
            }
            for x in b..=b2 {
                items.push(SetItem::Byte(x));
            }
            continue;
        }
        items.push(SetItem::Byte(b));
        tokens.push((b, false));
    }
    let _ = tokens;
    Ok(items)
}

fn expand_membership(items: &[SetItem], complement: bool, locale: LocaleKind) -> [bool; 256] {
    let mut set = [false; 256];
    for item in items {
        match *item {
            SetItem::Byte(b) | SetItem::RepeatWild(b) => set[usize::from(b)] = true,
            SetItem::Class(cls) => {
                for b in 0u8..=255 {
                    if in_class(b, cls, locale) {
                        set[usize::from(b)] = true;
                    }
                }
            }
        }
    }
    if complement {
        for flag in &mut set {
            *flag = !*flag;
        }
    }
    set
}

fn expand_to_bytes(items: &[SetItem], target_len: Option<usize>, locale: LocaleKind) -> Vec<u8> {
    let mut fixed_prefix = 0usize;
    let mut wild: Option<(usize, u8)> = None;
    let mut out = Vec::new();
    for item in items {
        match *item {
            SetItem::Byte(b) => out.push(b),
            SetItem::Class(cls) => {
                for b in 0u8..=255 {
                    if in_class(b, cls, locale) {
                        out.push(b);
                    }
                }
            }
            SetItem::RepeatWild(b) => {
                if wild.is_none() {
                    wild = Some((out.len(), b));
                }
            }
        }
    }
    let _ = &mut fixed_prefix;
    if let Some(tlen) = target_len {
        if let Some((pos, ch)) = wild {
            if tlen > out.len() {
                let extra = tlen - out.len();
                let mut res = Vec::with_capacity(tlen);
                res.extend_from_slice(&out[..pos]);
                res.resize(res.len() + extra, ch);
                res.extend_from_slice(&out[pos..]);
                return res;
            }
        } else if out.len() < tlen {
            if let Some(&last) = out.last() {
                out.resize(tlen, last);
            }
        }
    }
    out
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let _ = SPECS;
    let locale = current_locale(sys);
    let parsed = match parse_getopt_long(
        program_name,
        args,
        &REAL_SPECS,
        GetoptMode::StopAtFirstNonOpt,
        true,
        locale,
    ) {
        Ok(p) => p,
        Err(err) => {
            emit_stderr(sys, &err.stderr);
            return 1;
        }
    };

    let mut complement = false;
    let mut delete = false;
    let mut squeeze = false;
    let mut truncate_set1 = false;
    let mut c_locale = false;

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
                let text = format_version("tr", &["Jim Meyering"]);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Option { val, .. } => match val {
                x if x == b'A' as i32 => c_locale = true,
                x if x == b'c' as i32 => complement = true,
                x if x == b'd' as i32 => delete = true,
                x if x == b's' as i32 => squeeze = true,
                x if x == b't' as i32 => truncate_set1 = true,
                _ => {}
            },
        }
    }

    if parsed.operands.is_empty() {
        emit_stderr(sys, &format_missing_operand(program_name));
        return 1;
    }
    let max_ops = if delete && !squeeze { 1 } else { 2 };
    if parsed.operands.len() > max_ops {
        emit_stderr(
            sys,
            &format_extra_operand(program_name, parsed.operands[max_ops], locale),
        );
        return 1;
    }
    if parsed.operands.len() == 1 && !delete && !squeeze {
        emit_stderr(
            sys,
            &format_missing_operand_after(program_name, parsed.operands[0], locale),
        );
        return 1;
    }
    if parsed.operands.len() == 2 && delete && !squeeze {
        emit_stderr(
            sys,
            &format_extra_operand(program_name, parsed.operands[1], locale),
        );
        return 1;
    }

    let set_locale = if c_locale { LocaleKind::Posix } else { locale };

    let s1 = match parse_set(parsed.operands[0], false, program_name, set_locale, sys) {
        Ok(v) => v,
        Err(c) => return c,
    };
    let s2 = if parsed.operands.len() == 2 {
        match parse_set(parsed.operands[1], true, program_name, set_locale, sys) {
            Ok(v) => Some(v),
            Err(c) => return c,
        }
    } else {
        None
    };

    enum TrAction {
        SqueezeOnly([bool; 256]),
        DeleteOnly([bool; 256]),
        DeleteAndSqueeze([bool; 256], [bool; 256]),
        Translate([u8; 256]),
        TranslateAndSqueeze([u8; 256], [bool; 256]),
    }

    let action = if squeeze && s2.is_none() && !delete {
        TrAction::SqueezeOnly(expand_membership(&s1, complement, set_locale))
    } else if delete && s2.is_none() {
        TrAction::DeleteOnly(expand_membership(&s1, complement, set_locale))
    } else if delete && squeeze {
        let s2 = s2.as_ref().unwrap();
        TrAction::DeleteAndSqueeze(
            expand_membership(&s1, complement, set_locale),
            expand_membership(s2, false, set_locale),
        )
    } else {
        let s2 = s2.as_ref().unwrap();
        let mut xlate = [0u8; 256];
        for i in 0u8..=255 {
            xlate[usize::from(i)] = i;
        }
        if !complement && s1.len() == 1 && s2.len() == 1 {
            match (s1[0], s2[0]) {
                (SetItem::Class(CharClass::Lower), SetItem::Class(CharClass::Upper)) => {
                    for b in b'a'..=b'z' {
                        xlate[usize::from(b)] = b.to_ascii_uppercase();
                    }
                }
                (SetItem::Class(CharClass::Upper), SetItem::Class(CharClass::Lower)) => {
                    for b in b'A'..=b'Z' {
                        xlate[usize::from(b)] = b.to_ascii_lowercase();
                    }
                }
                _ => {
                    let b1 = expand_to_bytes(&s1, None, set_locale);
                    let b2 = expand_to_bytes(s2, Some(b1.len()), set_locale);
                    let limit = if truncate_set1 { b1.len().min(b2.len()) } else { b1.len() };
                    for (&src, &dst) in b1[..limit].iter().zip(b2.iter()) {
                        xlate[usize::from(src)] = dst;
                    }
                }
            }
        } else if complement {
            let in_s1 = expand_membership(&s1, false, set_locale);
            let mut b1 = Vec::new();
            for b in 0u8..=255 {
                if !in_s1[usize::from(b)] {
                    b1.push(b);
                }
            }
            let b2 = expand_to_bytes(s2, Some(b1.len()), set_locale);
            let limit = if truncate_set1 { b1.len().min(b2.len()) } else { b1.len() };
            for (&src, &dst) in b1[..limit].iter().zip(b2.iter()) {
                xlate[usize::from(src)] = dst;
            }
        } else {
            let b1 = expand_to_bytes(&s1, None, set_locale);
            let b2 = expand_to_bytes(s2, Some(b1.len()), set_locale);
            let limit = if truncate_set1 { b1.len().min(b2.len()) } else { b1.len() };
            for (&src, &dst) in b1[..limit].iter().zip(b2.iter()) {
                xlate[usize::from(src)] = dst;
            }
        }
        if squeeze {
            TrAction::TranslateAndSqueeze(xlate, expand_membership(s2, false, set_locale))
        } else {
            TrAction::Translate(xlate)
        }
    };

    let mut in_buf = [0u8; 16384];
    let mut out = Vec::with_capacity(16384);
    let mut prev: Option<u8> = None;

    loop {
        let n = match sys.read_stdin(&mut in_buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(errno) => {
                emit_stderr(sys, &format_error(program_name, Some(errno), b"standard input"));
                return 1;
            }
        };
        out.clear();
        let chunk = &in_buf[..n];
        match &action {
            TrAction::SqueezeOnly(in_sq) => {
                for &b in chunk {
                    if prev == Some(b) && in_sq[usize::from(b)] {
                        continue;
                    }
                    out.push(b);
                    prev = Some(b);
                }
            }
            TrAction::DeleteOnly(in_del) => {
                for &b in chunk {
                    if !in_del[usize::from(b)] {
                        out.push(b);
                    }
                }
            }
            TrAction::DeleteAndSqueeze(in_del, in_sq) => {
                for &b in chunk {
                    if in_del[usize::from(b)] {
                        continue;
                    }
                    if prev == Some(b) && in_sq[usize::from(b)] {
                        continue;
                    }
                    out.push(b);
                    prev = Some(b);
                }
            }
            TrAction::TranslateAndSqueeze(xlate, in_sq) => {
                for &b in chunk {
                    let xb = xlate[usize::from(b)];
                    if prev == Some(xb) && in_sq[usize::from(xb)] {
                        continue;
                    }
                    out.push(xb);
                    prev = Some(xb);
                }
            }
            TrAction::Translate(xlate) => {
                for &b in chunk {
                    out.push(xlate[usize::from(b)]);
                }
            }
        }
        if !out.is_empty() {
            if let Err(code) = write_stdout_checked(sys, program_name, &out, 1) {
                return code;
            }
        }
    }
    0
}
