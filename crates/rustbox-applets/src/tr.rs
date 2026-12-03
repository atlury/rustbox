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

#[derive(Clone, Copy, PartialEq, Eq)]
enum SetItem {
    Byte(u8),
    Equiv(u8),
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

fn unquote_set(s: &[u8], program_name: &[u8], sys: &mut dyn Sys) -> (Vec<u8>, Vec<bool>) {
    let mut out = Vec::with_capacity(s.len());
    let mut escaped = Vec::with_capacity(s.len());
    let mut i = 0usize;
    while i < s.len() {
        if s[i] == b'\\' {
            if i + 1 >= s.len() {
                emit_stderr(
                    sys,
                    &format_error(
                        program_name,
                        None,
                        b"warning: an unescaped backslash at end of string is not portable",
                    ),
                );
                out.push(b'\\');
                escaped.push(false);
                i += 1;
            } else {
                let next = s[i + 1];
                let (b, adv) = match next {
                    b'\\' => (b'\\', 2),
                    b'a' => (7, 2),
                    b'b' => (8, 2),
                    b'f' => (12, 2),
                    b'n' => (b'\n', 2),
                    b'r' => (b'\r', 2),
                    b't' => (b'\t', 2),
                    b'v' => (11, 2),
                    b'0'..=b'7' => {
                        let mut val = u16::from(next - b'0');
                        let mut a = 2usize;
                        while a < 4 && i + a < s.len() && (b'0'..=b'7').contains(&s[i + a]) {
                            let nv = val * 8 + u16::from(s[i + a] - b'0');
                            if nv > 255 {
                                break;
                            }
                            val = nv;
                            a += 1;
                        }
                        (val as u8, a)
                    }
                    other => (other, 2),
                };
                out.push(b);
                escaped.push(true);
                i += adv;
            }
        } else {
            out.push(s[i]);
            escaped.push(false);
            i += 1;
        }
    }
    (out, escaped)
}

fn find_closing_delim_unescaped(
    s: &[u8],
    escaped: &[bool],
    start: usize,
    delim: u8,
) -> Option<usize> {
    let mut i = start;
    while i + 1 < s.len() {
        if !escaped[i] && s[i] == delim && !escaped[i + 1] && s[i + 1] == b']' {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn parse_set(
    raw: &[u8],
    program_name: &[u8],
    locale: LocaleKind,
    sys: &mut dyn Sys,
) -> Result<Vec<SetItem>, i32> {
    let (s, escaped) = unquote_set(raw, program_name, sys);
    let mut items: Vec<SetItem> = Vec::new();
    let mut i = 0usize;

    while i < s.len() {
        if !escaped[i] && s[i] == b'[' {
            if i + 2 < s.len() && !escaped[i + 1] && (s[i + 1] == b':' || s[i + 1] == b'=') {
                let delim = s[i + 1];
                if let Some(close_delim) = find_closing_delim_unescaped(&s, &escaped, i + 2, delim)
                {
                    let inner = &s[i + 2..close_delim];
                    if inner.is_empty() {
                        if delim == b':' {
                            emit_stderr(
                                sys,
                                &format_error(
                                    program_name,
                                    None,
                                    b"missing character class name '[::]'",
                                ),
                            );
                        } else {
                            emit_stderr(
                                sys,
                                &format_error(
                                    program_name,
                                    None,
                                    b"missing equivalence class character '[==]'",
                                ),
                            );
                        }
                        return Err(1);
                    }
                    if delim == b':' {
                        let cls_opt = match inner {
                            b"alnum" => Some(CharClass::Alnum),
                            b"alpha" => Some(CharClass::Alpha),
                            b"blank" => Some(CharClass::Blank),
                            b"cntrl" => Some(CharClass::Cntrl),
                            b"digit" => Some(CharClass::Digit),
                            b"graph" => Some(CharClass::Graph),
                            b"lower" => Some(CharClass::Lower),
                            b"print" => Some(CharClass::Print),
                            b"punct" => Some(CharClass::Punct),
                            b"space" => Some(CharClass::Space),
                            b"upper" => Some(CharClass::Upper),
                            b"xdigit" => Some(CharClass::Xdigit),
                            _ => None,
                        };
                        if let Some(cls) = cls_opt {
                            items.push(SetItem::Class(cls));
                            i = close_delim + 2;
                            continue;
                        }
                        // Check if `[c*n]` repeat follows (`star_digits_closebracket` in GNU tr.c).
                        let mut has_repeat = false;
                        if i + 2 < s.len() && !escaped[i + 2] && s[i + 2] == b'*' {
                            let mut rk = i + 3;
                            while rk < s.len() && !escaped[rk] {
                                if s[rk] == b']' {
                                    has_repeat = true;
                                    break;
                                }
                                rk += 1;
                            }
                        }
                        if !has_repeat {
                            let mut msg = Vec::from(&b"invalid character class "[..]);
                            msg.extend_from_slice(&quote_locale(inner, locale));
                            emit_stderr(sys, &format_error(program_name, None, &msg));
                            return Err(1);
                        }
                    } else if inner.len() == 1 {
                        items.push(SetItem::Equiv(inner[0]));
                        i = close_delim + 2;
                        continue;
                    }
                }
            }

            // Try `[c*]` or `[c*n]` bracketed repeat construct (requires unescaped `*`, unescaped digits/], no escaped bytes in `[c*n]`).
            if i + 2 < s.len() && !escaped[i + 2] && s[i + 2] == b'*' {
                let ch = s[i + 1];
                let mut k = i + 3;
                let mut close_idx: Option<usize> = None;
                while k < s.len() && !escaped[k] {
                    if s[k] == b']' {
                        close_idx = Some(k);
                        break;
                    }
                    k += 1;
                }
                if let Some(cidx) = close_idx {
                    let rep_s = &s[i + 3..cidx];
                    if rep_s.is_empty() {
                        items.push(SetItem::RepeatWild(ch));
                    } else {
                        let radix = if rep_s[0] == b'0' { 8 } else { 10 };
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
                            items.push(SetItem::RepeatWild(ch));
                        } else {
                            for _ in 0..count {
                                items.push(SetItem::Byte(ch));
                            }
                        }
                    }
                    i = cidx + 1;
                    continue;
                }
            }
        }

        let b = s[i];
        if i + 2 < s.len() && !escaped[i + 1] && s[i + 1] == b'-' {
            let b2 = s[i + 2];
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
            i += 3;
            continue;
        }
        items.push(SetItem::Byte(b));
        i += 1;
    }

    Ok(items)
}

fn item_bytes_len(item: SetItem, locale: LocaleKind) -> usize {
    match item {
        SetItem::Byte(_) | SetItem::Equiv(_) => 1,
        SetItem::Class(cls) => (0u8..=255).filter(|&b| in_class(b, cls, locale)).count(),
        SetItem::RepeatWild(_) => 0,
    }
}

fn validate_case_classes(
    s1: &[SetItem],
    s2: &[SetItem],
    locale: LocaleKind,
    program_name: &[u8],
    sys: &mut dyn Sys,
) -> Result<(), i32> {
    let expand_steps = |items: &[SetItem]| -> Vec<(bool, Option<CharClass>)> {
        let mut steps = Vec::new();
        for &item in items {
            match item {
                SetItem::Byte(_) | SetItem::Equiv(_) => steps.push((true, None)),
                SetItem::RepeatWild(_) => {}
                SetItem::Class(cls) => {
                    let ul = if matches!(cls, CharClass::Lower | CharClass::Upper) {
                        Some(cls)
                    } else {
                        None
                    };
                    let n = item_bytes_len(item, locale);
                    for k in 0..n {
                        steps.push((k == 0, ul));
                    }
                }
            }
        }
        steps
    };
    let st1 = expand_steps(s1);
    let st2 = expand_steps(s2);
    let mut i1 = 0usize;
    let mut i2 = 0usize;
    while i1 < st1.len() && i2 < st2.len() {
        let (new1, c1) = st1[i1];
        let (new2, c2) = st2[i2];
        if new2 && c2.is_some() && !(new1 && c1.is_some()) {
            emit_stderr(
                sys,
                &format_error(
                    program_name,
                    None,
                    b"misaligned [:upper:] and/or [:lower:] construct",
                ),
            );
            return Err(1);
        }
        if c2.is_some() {
            let n1 = item_bytes_len(SetItem::Class(c1.unwrap()), locale);
            let n2 = item_bytes_len(SetItem::Class(c2.unwrap()), locale);
            i1 += n1;
            i2 += n2;
        } else {
            i1 += 1;
            i2 += 1;
        }
    }
    Ok(())
}

fn resolve_s2_wildcards(items: &[SetItem], s1_len: usize, locale: LocaleKind) -> Vec<SetItem> {
    let fixed_len: usize = items.iter().map(|&it| item_bytes_len(it, locale)).sum();
    let wild_fill = s1_len.saturating_sub(fixed_len);
    let mut out = Vec::with_capacity(items.len() + wild_fill);
    let mut used_wild = false;
    for &it in items {
        match it {
            SetItem::RepeatWild(ch) if !used_wild => {
                used_wild = true;
                for _ in 0..wild_fill {
                    out.push(SetItem::Byte(ch));
                }
            }
            SetItem::RepeatWild(_) => {}
            other => out.push(other),
        }
    }
    out
}

fn expand_membership(items: &[SetItem], complement: bool, locale: LocaleKind) -> [bool; 256] {
    let mut set = [false; 256];
    for item in items {
        match *item {
            SetItem::Byte(b) | SetItem::Equiv(b) | SetItem::RepeatWild(b) => {
                set[usize::from(b)] = true
            }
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
            SetItem::Byte(b) | SetItem::Equiv(b) => out.push(b),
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

    let s1 = match parse_set(parsed.operands[0], program_name, set_locale, sys) {
        Ok(v) => v,
        Err(c) => return c,
    };
    let mut s2_opt = if parsed.operands.len() == 2 {
        match parse_set(parsed.operands[1], program_name, set_locale, sys) {
            Ok(v) => Some(v),
            Err(c) => return c,
        }
    } else {
        None
    };

    if s1.iter().any(|it| matches!(it, SetItem::RepeatWild(_))) {
        emit_stderr(
            sys,
            &format_error(
                program_name,
                None,
                b"the [c*] repeat construct may not appear in string1",
            ),
        );
        return 1;
    }

    let translating = !delete && s2_opt.is_some();
    if let Some(ref mut s2) = s2_opt {
        let indef_count = s2
            .iter()
            .filter(|it| matches!(it, SetItem::RepeatWild(_)))
            .count();
        if indef_count > 1 {
            emit_stderr(
                sys,
                &format_error(
                    program_name,
                    None,
                    b"only one [c*] repeat construct may appear in string2",
                ),
            );
            return 1;
        }
        if !translating {
            if indef_count > 0 {
                emit_stderr(
                    sys,
                    &format_error(
                        program_name,
                        None,
                        b"the [c*] construct may appear in string2 only when translating",
                    ),
                );
                return 1;
            }
        } else {
            if s2.iter().any(|it| matches!(it, SetItem::Equiv(_))) {
                emit_stderr(
                    sys,
                    &format_error(
                        program_name,
                        None,
                        b"[=c=] expressions may not appear in string2 when translating",
                    ),
                );
                return 1;
            }
            if s2.iter().any(|it| {
                matches!(it, SetItem::Class(cls) if !matches!(cls, CharClass::Upper | CharClass::Lower))
            }) {
                emit_stderr(
                    sys,
                    &format_error(
                        program_name,
                        None,
                        b"when translating, the only character classes that may appear in\nstring2 are 'upper' and 'lower'",
                    ),
                );
                return 1;
            }

            let s1_eff_len = if complement {
                let in_s1 = expand_membership(&s1, false, set_locale);
                in_s1.iter().filter(|&&present| !present).count()
            } else {
                s1.iter().map(|&it| item_bytes_len(it, set_locale)).sum()
            };
            *s2 = resolve_s2_wildcards(s2, s1_eff_len, set_locale);

            let s2_has_class = s2.iter().any(|it| matches!(it, SetItem::Class(_)));
            if !complement && s2_has_class {
                if let Err(c) = validate_case_classes(&s1, s2, set_locale, program_name, sys) {
                    return c;
                }
            }

            let target = if truncate_set1 { None } else { Some(s1_eff_len) };
            let s2_len: usize = s2.iter().map(|&it| item_bytes_len(it, set_locale)).sum();
            if s1_eff_len > s2_len && !truncate_set1 {
                if s2.is_empty() {
                    emit_stderr(
                        sys,
                        &format_error(
                            program_name,
                            None,
                            b"when not truncating set1, string2 must be non-empty",
                        ),
                    );
                    return 1;
                }
                if matches!(s2.last(), Some(SetItem::Class(_))) {
                    emit_stderr(
                        sys,
                        &format_error(
                            program_name,
                            None,
                            b"when translating with string1 longer than string2,\nthe latter string must not end with a character class",
                        ),
                    );
                    return 1;
                }
            }

            let s1_has_class = s1.iter().any(|it| matches!(it, SetItem::Class(_)));
            if complement && s1_has_class {
                let b2 = expand_to_bytes(s2, target, set_locale);
                let homogeneous = b2.first().is_none_or(|&f| b2.iter().all(|&b| b == f));
                if !(b2.len() == s1_eff_len && homogeneous) {
                    emit_stderr(
                        sys,
                        &format_error(
                            program_name,
                            None,
                            b"when translating with complemented character classes,\nstring2 must map all characters in the domain to one",
                        ),
                    );
                    return 1;
                }
            }
        }
    }
    let s2 = s2_opt.as_deref();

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
                    let target = if truncate_set1 { None } else { Some(b1.len()) };
                    let b2 = expand_to_bytes(s2, target, set_locale);
                    let limit = b1.len().min(b2.len());
                    for (&src, &dst) in b1[..limit].iter().zip(b2.iter()) {
                        xlate[usize::from(src)] = dst;
                    }
                }
            }
        } else {
            let b1 = if complement {
                let in_s1 = expand_membership(&s1, false, set_locale);
                (0u8..=255).filter(|&b| !in_s1[usize::from(b)]).collect()
            } else {
                expand_to_bytes(&s1, None, set_locale)
            };
            let target = if truncate_set1 { None } else { Some(b1.len()) };
            let b2 = expand_to_bytes(s2, target, set_locale);
            let limit = b1.len().min(b2.len());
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
