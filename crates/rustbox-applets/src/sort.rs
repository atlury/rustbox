// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use core::cmp::Ordering;
use rustbox_core::argmatch::{argmatch, format_argmatch_error};
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info, append_try_help,
    format_error, format_version,
};
use rustbox_core::extfloat80::parse_f80;
use rustbox_core::locale::LocaleKind;
use rustbox_core::mcel::decode_utf8_char;
use rustbox_core::quote::{quote_locale, quote_shell_escape, quote_shell_escape_always};
use rustbox_core::utmp::MONTH_ABBR;
use rustbox_sys::Sys;

use crate::common::{
    current_locale, emit_stderr, is_posixly_correct, locale_decimal_point, locale_thousands_sep,
    locale_thousands_sep_ignored, write_stdout_checked,
};

const SORT_FAILURE: i32 = 2;
const DEFAULT_NMERGE: usize = 16;
const MIN_SORT_SIZE: u64 = 512;
const PHYS_MEM_FALLBACK: u128 = 256 * 1024 * 1024;
const EMFILE: i32 = 24;

#[derive(Clone, Copy, PartialEq, Eq)]
enum SortWord {
    GeneralNumeric,
    HumanNumeric,
    Month,
    Numeric,
    Random,
    Version,
}

const SORT_WORD_ENTRIES: [(&[u8], SortWord); 6] = [
    (b"general-numeric", SortWord::GeneralNumeric),
    (b"human-numeric", SortWord::HumanNumeric),
    (b"month", SortWord::Month),
    (b"numeric", SortWord::Numeric),
    (b"random", SortWord::Random),
    (b"version", SortWord::Version),
];

const CHECK_ENTRIES: [(&[u8], u8); 3] = [
    (b"diagnose-first", b'c'),
    (b"quiet", b'C'),
    (b"silent", b'C'),
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum IgnoreMode {
    NonDictionary,
    NonPrinting,
}

#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Copy, Default)]
struct KeyOpts {
    ignore_blanks_start: bool,
    ignore_blanks_end: bool,
    ignore: Option<IgnoreMode>,
    ignore_case: bool,
    general_numeric: bool,
    human_numeric: bool,
    month: bool,
    numeric: bool,
    random: bool,
    reverse: bool,
    version: bool,
}

impl KeyOpts {
    fn is_default_compare(&self) -> bool {
        !(self.ignore.is_some()
            || self.ignore_case
            || self.ignore_blanks_start
            || self.ignore_blanks_end
            || self.general_numeric
            || self.human_numeric
            || self.month
            || self.numeric
            || self.random
            || self.version)
    }

    fn is_numeric_mode(&self) -> bool {
        self.numeric || self.general_numeric || self.human_numeric
    }

    fn set_ordering_char(&mut self, c: u8, start: bool, end: bool) -> bool {
        match c {
            b'b' => {
                if start {
                    self.ignore_blanks_start = true;
                }
                if end {
                    self.ignore_blanks_end = true;
                }
            }
            b'd' => self.ignore = Some(IgnoreMode::NonDictionary),
            b'f' => self.ignore_case = true,
            b'g' => self.general_numeric = true,
            b'h' => self.human_numeric = true,
            b'i' => {
                if self.ignore.is_none() {
                    self.ignore = Some(IgnoreMode::NonPrinting);
                }
            }
            b'M' => self.month = true,
            b'n' => self.numeric = true,
            b'R' => self.random = true,
            b'r' => self.reverse = true,
            b'V' => self.version = true,
            _ => return false,
        }
        true
    }

    fn to_short_opts(self) -> Vec<u8> {
        let mut s = Vec::new();
        if self.ignore_blanks_start || self.ignore_blanks_end {
            s.push(b'b');
        }
        if self.ignore == Some(IgnoreMode::NonDictionary) {
            s.push(b'd');
        }
        if self.ignore_case {
            s.push(b'f');
        }
        if self.general_numeric {
            s.push(b'g');
        }
        if self.human_numeric {
            s.push(b'h');
        }
        if self.ignore == Some(IgnoreMode::NonPrinting) {
            s.push(b'i');
        }
        if self.month {
            s.push(b'M');
        }
        if self.numeric {
            s.push(b'n');
        }
        if self.random {
            s.push(b'R');
        }
        if self.reverse {
            s.push(b'r');
        }
        if self.version {
            s.push(b'V');
        }
        s
    }

    fn incompatible_count(&self) -> u8 {
        u8::from(self.numeric)
            + u8::from(self.general_numeric)
            + u8::from(self.human_numeric)
            + u8::from(self.month)
            + u8::from(self.version || self.random || self.ignore.is_some())
    }
}

#[derive(Clone)]
struct KeyField {
    sword: usize, // usize::MAX means line start
    schar: usize,
    eword: Option<usize>,
    echar: usize,
    opts: KeyOpts,
    traditional: Option<(usize, Option<(usize, bool)>)>,
}

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(b" [OPTION]... [FILE]...\n  or:  ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " [OPTION]... --files0-from=F\n",
            "Write sorted concatenation of all FILE(s) to standard output.\n\n",
            "With no FILE, or when FILE is -, read standard input.\n\n",
            "Mandatory arguments to long options are mandatory for short options too.\n",
            "Ordering options:\n\n",
            "  -b, --ignore-leading-blanks\n",
            "         ignore leading blanks when finding sort keys in each line\n",
            "  -d, --dictionary-order\n",
            "         consider only blanks and alphanumeric characters\n",
            "  -f, --ignore-case\n",
            "         fold lower case to upper case characters\n",
            "  -g, --general-numeric-sort\n",
            "         compare according to general numerical value\n",
            "  -i, --ignore-nonprinting\n",
            "         consider only printable characters\n",
            "  -M, --month-sort\n",
            "         compare (unknown) < 'JAN' < ... < 'DEC'\n",
            "  -h, --human-numeric-sort\n",
            "         compare human readable numbers (e.g., 2K 1G)\n",
            "  -n, --numeric-sort\n",
            "         compare according to string numerical value;\n",
            "         see full documentation for supported strings\n",
            "  -R, --random-sort\n",
            "         shuffle, but group identical keys.  See also shuf(1)\n",
            "      --random-source=FILE\n",
            "         get random bytes from FILE\n",
            "  -r, --reverse\n",
            "         reverse the result of comparisons\n",
            "      --sort=WORD\n",
            "         sort according to WORD:\n",
            "           general-numeric -g, human-numeric -h, month -M,\n",
            "           numeric -n, random -R, version -V\n",
            "  -V, --version-sort\n",
            "         natural sort of (version) numbers within text\n",
            "\nOther options:\n\n",
            "      --batch-size=NMERGE\n",
            "         merge at most NMERGE inputs at once; for more use temp files\n",
            "  -c, --check, --check=diagnose-first\n",
            "         check for sorted input; do not sort\n",
            "  -C, --check=quiet, --check=silent\n",
            "         like -c, but do not report first bad line\n",
            "      --compress-program=PROG\n",
            "         compress temporaries with PROG; decompress them with PROG -d\n",
            "      --debug\n",
            "         annotate the part of the line used to sort,\n",
            "         and warn about questionable usage to standard error\n",
            "      --files0-from=F\n",
            "         read input from the files specified by NUL-terminated names in file F;\n",
            "         If F is -, read names from standard input\n",
            "  -k, --key=KEYDEF\n",
            "         sort via a key; KEYDEF gives location and type\n",
            "  -m, --merge\n",
            "         merge already sorted files; do not sort\n",
            "  -o, --output=FILE\n",
            "         write result to FILE instead of standard output\n",
            "  -s, --stable\n",
            "         stabilize sort by disabling last-resort comparison\n",
            "  -S, --buffer-size=SIZE\n",
            "         use SIZE for main memory buffer\n",
            "  -t, --field-separator=SEP\n",
            "         use SEP instead of non-blank to blank transition\n",
            "  -T, --temporary-directory=DIR\n",
            "         use DIR for temporaries, not $TMPDIR or /tmp;\n",
            "         multiple options specify multiple directories\n",
            "      --parallel=N\n",
            "         change the number of sorts run concurrently to N\n",
            "  -u, --unique\n",
            "         output only the first of lines with equal keys;\n",
            "         with -c, check for strict ordering\n",
            "  -z, --zero-terminated\n",
            "         line delimiter is NUL, not newline\n",
        )
        .as_bytes(),
    );
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    out.extend_from_slice(
        concat!(
            "\nKEYDEF is F[.C][OPTS][,F[.C][OPTS]] for start and stop position, where F is a\n",
            "field number and C a character position in the field; both are origin 1, and\n",
            "the stop position defaults to the line's end.  If neither -t nor -b is in\n",
            "effect, characters in a field are counted from the beginning of the preceding\n",
            "whitespace.  OPTS is one or more single-letter ordering options [bdfgiMhnRrV],\n",
            "which override global ordering options for that key.  If no key is given, use\n",
            "the entire line as the key.  Use --debug to diagnose incorrect key usage.\n",
            "\nSIZE may be followed by the following multiplicative suffixes:\n",
            "% 1% of memory, b 1, K 1024 (default), and so on for M, G, T, P, E, Z, Y, R, Q.\n\n",
            "*** WARNING ***\n",
            "The locale specified by the environment affects sort order.\n",
            "Set LC_ALL=C to get the traditional sort order that uses\n",
            "native byte values.\n",
        )
        .as_bytes(),
    );
    append_ancillary_info(&mut out, "sort");
    out
}

#[inline]
fn is_blank(b: u8) -> bool {
    b == b' ' || b == b'\t' || b == b'\n'
}

fn badfieldspec(program_name: &[u8], spec: &[u8], msgid: &[u8], locale: LocaleKind, sys: &mut dyn Sys) -> i32 {
    let mut msg = Vec::from(msgid);
    msg.extend_from_slice(b": invalid field specification ");
    msg.extend_from_slice(&quote_locale(spec, locale));
    emit_stderr(sys, &format_error(program_name, None, &msg));
    SORT_FAILURE
}

fn parse_field_count(raw: &[u8]) -> Option<(usize, &[u8])> {
    if raw.is_empty() || !raw[0].is_ascii_digit() {
        return None;
    }
    let mut val = 0usize;
    let mut i = 0usize;
    let mut overflow = false;
    while i < raw.len() && raw[i].is_ascii_digit() {
        let d = usize::from(raw[i] - b'0');
        match val.checked_mul(10).and_then(|v| v.checked_add(d)) {
            Some(nv) => val = nv,
            None => {
                overflow = true;
                val = usize::MAX;
            }
        }
        i += 1;
    }
    if overflow {
        val = usize::MAX;
    }
    Some((val, &raw[i..]))
}

fn parse_keydef_checked(
    program_name: &[u8],
    raw: &[u8],
    locale: LocaleKind,
    sys: &mut dyn Sys,
) -> Result<KeyField, i32> {
    let bad_count = |sys: &mut dyn Sys, msgid: &[u8], s: &[u8]| -> i32 {
        let mut msg = Vec::from(msgid);
        msg.extend_from_slice(b": invalid count at start of ");
        msg.extend_from_slice(&quote_locale(s, locale));
        emit_stderr(sys, &format_error(program_name, None, &msg));
        SORT_FAILURE
    };

    let Some((mut sword, mut rest)) = parse_field_count(raw) else {
        return Err(bad_count(sys, b"invalid number at field start", raw));
    };
    if sword == 0 {
        return Err(badfieldspec(program_name, raw, b"field number is zero", locale, sys));
    }
    sword -= 1;

    let mut schar = 0usize;
    if let Some(after_dot) = rest.strip_prefix(b".") {
        let Some((sc, r2)) = parse_field_count(after_dot) else {
            return Err(bad_count(sys, b"invalid number after '.'", after_dot));
        };
        if sc == 0 {
            return Err(badfieldspec(program_name, raw, b"character offset is zero", locale, sys));
        }
        schar = sc - 1;
        rest = r2;
    }
    if sword == 0 && schar == 0 {
        sword = usize::MAX;
    }

    let mut ko = KeyOpts::default();
    while !rest.is_empty() && rest[0] != b',' {
        if !ko.set_ordering_char(rest[0], true, false) {
            break;
        }
        rest = &rest[1..];
    }

    let mut eword = None;
    let mut echar = 0usize;
    if let Some(after_comma) = rest.strip_prefix(b",") {
        let Some((ew, mut r2)) = parse_field_count(after_comma) else {
            return Err(bad_count(sys, b"invalid number after ','", after_comma));
        };
        if ew == 0 {
            return Err(badfieldspec(program_name, raw, b"field number is zero", locale, sys));
        }
        eword = Some(ew - 1);
        if let Some(after_dot) = r2.strip_prefix(b".") {
            let Some((ec, r3)) = parse_field_count(after_dot) else {
                return Err(bad_count(sys, b"invalid number after '.'", after_dot));
            };
            echar = ec;
            r2 = r3;
        }
        while !r2.is_empty() {
            if !ko.set_ordering_char(r2[0], false, true) {
                break;
            }
            r2 = &r2[1..];
        }
        rest = r2;
    }

    if !rest.is_empty() {
        return Err(badfieldspec(program_name, raw, b"stray character in field spec", locale, sys));
    }

    Ok(KeyField {
        sword,
        schar,
        eword,
        echar,
        opts: ko,
        traditional: None,
    })
}

fn find_field_bounds(line: &[u8], tab: Option<u8>, kf: &KeyField) -> (usize, usize) {
    let mut i = 0usize;
    let mut beg = 0usize;
    if kf.sword != usize::MAX {
        if let Some(sep) = tab {
            let mut rem = kf.sword;
            while i < line.len() && rem > 0 {
                if let Some(rel) = line[i..].iter().position(|&b| b == sep) {
                    i += rel + 1;
                    rem -= 1;
                } else {
                    i = line.len();
                    break;
                }
            }
            beg = i;
        } else {
            let mut rem = kf.sword;
            while i < line.len() && rem > 0 {
                while i < line.len() && is_blank(line[i]) {
                    i += 1;
                }
                while i < line.len() && !is_blank(line[i]) {
                    i += 1;
                }
                rem -= 1;
            }
            beg = i;
        }
    }
    if kf.opts.ignore_blanks_start {
        while beg < line.len() && is_blank(line[beg]) {
            beg += 1;
        }
    }
    beg = beg.saturating_add(kf.schar).min(line.len());

    let lim = match kf.eword {
        None => line.len(),
        Some(ew) => {
            let mut p = 0usize;
            if let Some(sep) = tab {
                let mut rem = ew;
                while p < line.len() && rem > 0 {
                    if let Some(rel) = line[p..].iter().position(|&b| b == sep) {
                        p += rel + 1;
                        rem -= 1;
                    } else {
                        p = line.len();
                        break;
                    }
                }
                if kf.echar == 0 {
                    if p < line.len() {
                        if let Some(rel) = line[p..].iter().position(|&b| b == sep) {
                            p += rel;
                        } else {
                            p = line.len();
                        }
                    }
                    p
                } else {
                    if kf.opts.ignore_blanks_end {
                        while p < line.len() && is_blank(line[p]) {
                            p += 1;
                        }
                    }
                    p.saturating_add(kf.echar).min(line.len())
                }
            } else {
                let mut rem = ew;
                while p < line.len() && rem > 0 {
                    while p < line.len() && is_blank(line[p]) {
                        p += 1;
                    }
                    while p < line.len() && !is_blank(line[p]) {
                        p += 1;
                    }
                    rem -= 1;
                }
                if kf.echar == 0 {
                    while p < line.len() && is_blank(line[p]) {
                        p += 1;
                    }
                    while p < line.len() && !is_blank(line[p]) {
                        p += 1;
                    }
                    p
                } else {
                    if kf.opts.ignore_blanks_end {
                        while p < line.len() && is_blank(line[p]) {
                            p += 1;
                        }
                    }
                    p.saturating_add(kf.echar).min(line.len())
                }
            }
        }
    };
    if beg >= lim { (beg, beg) } else { (beg, lim) }
}

fn parse_numeric_prefix(
    s: &[u8],
    dec_pt: u8,
    thou_sep: Option<u8>,
) -> (usize, bool /*neg*/, Vec<u8>, Vec<u8>, bool /*saw_nonzero*/) {
    let mut i = 0usize;
    while i < s.len() && is_blank(s[i]) {
        i += 1;
    }
    if i >= s.len() {
        return (i, false, Vec::new(), Vec::new(), false);
    }
    let neg = s[i] == b'-';
    if neg {
        i += 1;
    }
    let mut p = i;
    let mut int_d = Vec::new();
    let mut saw_zero = false;
    let mut saw_nonzero = false;
    let mut last_was_sep = false;
    while p < s.len() {
        let b = s[p];
        if b.is_ascii_digit() {
            last_was_sep = false;
            if b != b'0' {
                saw_nonzero = true;
            }
            if b == b'0' && int_d.is_empty() {
                saw_zero = true;
            } else {
                int_d.push(b);
            }
            p += 1;
        } else if Some(b) == thou_sep && (!int_d.is_empty() || saw_zero) && !last_was_sep {
            last_was_sep = true;
            p += 1;
        } else {
            break;
        }
    }
    let consumed_int_end = if last_was_sep { p - 1 } else { p };
    let mut frac_d = Vec::new();
    let mut consumed_end = consumed_int_end;
    let mut saw_frac_digit = false;
    if !last_was_sep && s.get(consumed_int_end) == Some(&dec_pt) {
        let frac_start = consumed_int_end + 1;
        let mut fe = frac_start;
        while fe < s.len() && s[fe].is_ascii_digit() {
            if s[fe] != b'0' {
                saw_nonzero = true;
            }
            saw_frac_digit = true;
            fe += 1;
        }
        consumed_end = fe;
        let mut trim = fe;
        while trim > frac_start && s[trim - 1] == b'0' {
            trim -= 1;
        }
        if trim > frac_start {
            frac_d.extend_from_slice(&s[frac_start..trim]);
        }
    }
    let saw_digit = !int_d.is_empty() || saw_zero || saw_frac_digit;
    let consumed = if saw_digit { consumed_end } else { i.min(s.len()) };
    (consumed, neg, int_d, frac_d, saw_nonzero)
}

fn human_unit_order(b: u8) -> u8 {
    match b {
        b'k' | b'K' => 1,
        b'M' => 2,
        b'G' => 3,
        b'T' => 4,
        b'P' => 5,
        b'E' => 6,
        b'Z' => 7,
        b'Y' => 8,
        b'R' => 9,
        b'Q' => 10,
        _ => 0,
    }
}

fn strnum_cmp(a: &[u8], b: &[u8], dec_pt: u8, thou_sep: Option<u8>, human: bool) -> (Ordering, usize, usize, bool, bool) {
    let (ca, neg_a, ia, fa, nz_a) = parse_numeric_prefix(a, dec_pt, thou_sep);
    let (cb, neg_b, ib, fb, nz_b) = parse_numeric_prefix(b, dec_pt, thou_sep);
    let unit_for = |slice: &[u8], consumed: usize, nonzero: bool| -> (u8, usize) {
        if !human || !nonzero {
            return (0, consumed);
        }
        let r = slice.get(consumed).copied().map_or(0, human_unit_order);
        (r, if r > 0 { consumed + 1 } else { consumed })
    };
    let (ra, ca_full) = unit_for(a, ca, nz_a);
    let (rb, cb_full) = unit_for(b, cb, nz_b);
    let has_a = nz_a || ca > 0 && (a[..ca].iter().any(u8::is_ascii_digit));
    let has_b = nz_b || cb > 0 && (b[..cb].iter().any(u8::is_ascii_digit));

    let za = !nz_a;
    let zb = !nz_b;
    if za && zb {
        return (Ordering::Equal, ca_full, cb_full, has_a, has_b);
    }
    if za {
        return (if neg_b { Ordering::Greater } else { Ordering::Less }, ca_full, cb_full, has_a, has_b);
    }
    if zb {
        return (if neg_a { Ordering::Less } else { Ordering::Greater }, ca_full, cb_full, has_a, has_b);
    }
    if neg_a != neg_b {
        return (if neg_a { Ordering::Less } else { Ordering::Greater }, ca_full, cb_full, has_a, has_b);
    }
    let mut mag_cmp = if human { ra.cmp(&rb) } else { Ordering::Equal };
    if mag_cmp == Ordering::Equal {
        mag_cmp = ia.len().cmp(&ib.len()).then_with(|| ia.cmp(&ib));
    }
    if mag_cmp == Ordering::Equal {
        let common = fa.len().min(fb.len());
        mag_cmp = fa[..common].cmp(&fb[..common]);
        if mag_cmp == Ordering::Equal {
            mag_cmp = fa.len().cmp(&fb.len());
        }
    }
    let ord = if neg_a { mag_cmp.reverse() } else { mag_cmp };
    (ord, ca_full, cb_full, has_a, has_b)
}

fn general_num_cmp(a: &[u8], b: &[u8], dec_pt: u8) -> (Ordering, usize, usize, bool, bool) {
    let skip_b = |s: &[u8]| {
        let mut i = 0;
        while i < s.len() && is_blank(s[i]) {
            i += 1;
        }
        i
    };
    let ba = skip_b(a);
    let bb = skip_b(b);
    let pa = parse_f80(&a[ba..], dec_pt);
    let pb = parse_f80(&b[bb..], dec_pt);
    let ca = pa.as_ref().map_or(ba, |p| ba + p.consumed);
    let cb = pb.as_ref().map_or(bb, |p| bb + p.consumed);
    let ok_a = pa.is_some();
    let ok_b = pb.is_some();
    let ord = match (pa, pb) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Less,
        (Some(_), None) => Ordering::Greater,
        (Some(va), Some(vb)) => va.value.sort_general_cmp(vb.value),
    };
    (ord, ca, cb, ok_a, ok_b)
}

fn latin1_to_upper(b: u8) -> u8 {
    match b {
        b'a'..=b'z' | 0xe0..=0xf6 | 0xf8..=0xfe => b - 32,
        _ => b,
    }
}

fn utf8_french_upper_prefix(s: &[u8]) -> Option<(&'static [u8], usize)> {
    const TABLE: [(&[u8], usize); 12] = [
        (b"JANV.", 1),
        (b"F\xc3\x89VR.", 2),
        (b"MARS", 3),
        (b"AVRIL", 4),
        (b"MAI", 5),
        (b"JUIN", 6),
        (b"JUIL.", 7),
        (b"AO\xc3\x9bT", 8),
        (b"SEPT.", 9),
        (b"OCT.", 10),
        (b"NOV.", 11),
        (b"D\xc3\x89C.", 12),
    ];
    let mut norm = Vec::with_capacity(s.len().min(24));
    let mut byte_ends = Vec::with_capacity(24);
    let mut i = 0usize;
    while i < s.len() && norm.len() < 16 {
        if is_blank(s[i]) {
            i += 1;
            continue;
        }
        if s[i].is_ascii() {
            norm.push(s[i].to_ascii_uppercase());
            i += 1;
            byte_ends.push(i);
        } else if s[i] == 0xc3 && i + 1 < s.len() {
            let b1 = match s[i + 1] {
                0xa0..=0xb6 | 0xb8..=0xbe => s[i + 1] - 32,
                x => x,
            };
            norm.push(0xc3);
            byte_ends.push(i + 2);
            norm.push(b1);
            byte_ends.push(i + 2);
            i += 2;
        } else {
            norm.push(s[i]);
            i += 1;
            byte_ends.push(i);
        }
    }
    let mut best: Option<(&'static [u8], usize, usize)> = None;
    for &(m, rank) in &TABLE {
        if norm.starts_with(m) {
            let end_byte = byte_ends[m.len() - 1];
            if best.is_none_or(|b| m.len() > b.2) {
                best = Some((m, rank, end_byte));
            }
        }
    }
    best.map(|(m, _, end_b)| (m, end_b))
}

fn month_rank(s: &[u8], locale: LocaleKind, is_french: bool, dec_pt: u8) -> (u8, usize) {
    let mut i = 0usize;
    while i < s.len() && is_blank(s[i]) {
        i += 1;
    }
    let rest = &s[i..];
    if locale == LocaleKind::Iso88591 {
        const FR_L1: [&[u8]; 12] = [
            b"JANV.", b"F\xc9VR.", b"MARS", b"AVRIL", b"MAI", b"JUIN",
            b"JUIL.", b"AO\xdbT", b"SEPT.", b"OCT.", b"NOV.", b"D\xc9C.",
        ];
        let mut folded = Vec::with_capacity(rest.len().min(16));
        let mut end_idx = Vec::with_capacity(16);
        for (idx, &b) in rest.iter().enumerate() {
            if is_blank(b) {
                continue;
            }
            folded.push(latin1_to_upper(b));
            end_idx.push(idx + 1);
            if folded.len() >= 12 {
                break;
            }
        }
        for (m_idx, &m) in FR_L1.iter().enumerate() {
            if folded.starts_with(m) {
                return (m_idx as u8 + 1, i + end_idx[m.len() - 1]);
            }
        }
        return (0, i);
    } else if locale == LocaleKind::Utf8 && is_french {
        if let Some((matched, end_b)) = utf8_french_upper_prefix(rest) {
            const TABLE: [&[u8]; 12] = [
                b"JANV.",
                b"F\xc3\x89VR.",
                b"MARS",
                b"AVRIL",
                b"MAI",
                b"JUIN",
                b"JUIL.",
                b"AO\xc3\x9bT",
                b"SEPT.",
                b"OCT.",
                b"NOV.",
                b"D\xc3\x89C.",
            ];
            if let Some(pos) = TABLE.iter().position(|&t| t == matched) {
                return (pos as u8 + 1, i + end_b);
            }
        }
        return (0, i);
    } else if locale == LocaleKind::EucJp {
        const JA: [&[u8]; 12] = [
            b"1\xb7\xee", b"2\xb7\xee", b"3\xb7\xee", b"4\xb7\xee",
            b"5\xb7\xee", b"6\xb7\xee", b"7\xb7\xee", b"8\xb7\xee",
            b"9\xb7\xee", b"10\xb7\xee", b"11\xb7\xee", b"12\xb7\xee",
        ];
        for (idx, &m) in JA.iter().enumerate() {
            if rest.starts_with(m) {
                return (idx as u8 + 1, i + m.len());
            }
        }
        return (0, i);
    } else if locale == LocaleKind::Utf8 && dec_pt == b',' {
        const TR: [&[u8]; 12] = [
            b"OCA", b"\xc5\x9eUB", b"MAR", b"N\xc4\xb0S", b"MAY", b"HAZ",
            b"TEM", b"A\xc4\x9eU", b"EYL", b"EK\xc4\xb0", b"KAS", b"ARA",
        ];
        for (idx, &m) in TR.iter().enumerate() {
            if rest.len() >= m.len() && rest[..m.len()].eq_ignore_ascii_case(m) {
                return (idx as u8 + 1, i + m.len());
            }
        }
        return (0, i);
    }
    let mut folded = [0u8; 3];
    let mut ends = [0usize; 3];
    let mut k = 0usize;
    for (idx, &b) in rest.iter().enumerate() {
        if is_blank(b) {
            continue;
        }
        folded[k] = b.to_ascii_uppercase();
        ends[k] = idx + 1;
        k += 1;
        if k == 3 {
            break;
        }
    }
    if k == 3 {
        for (idx, &m) in MONTH_ABBR.iter().enumerate() {
            if folded.eq_ignore_ascii_case(m) {
                return (idx as u8 + 1, i + ends[2]);
            }
        }
    }
    (0, i)
}

fn file_prefixlen(s: &[u8]) -> usize {
    let n = s.len();
    let mut prefixlen = 0usize;
    let mut i = 0usize;
    while i < n {
        i += 1;
        prefixlen = i;
        while i + 1 < n && s[i] == b'.' && (s[i + 1].is_ascii_alphabetic() || s[i + 1] == b'~') {
            i += 2;
            while i < n && (s[i].is_ascii_alphanumeric() || s[i] == b'~') {
                i += 1;
            }
        }
    }
    prefixlen
}

fn verrevcmp(s1: &[u8], s2: &[u8]) -> Ordering {
    let order_val = |s: &[u8], pos: usize| -> i32 {
        if pos == s.len() {
            return -1;
        }
        let c = s[pos];
        if c.is_ascii_digit() {
            0
        } else if c.is_ascii_alphabetic() {
            i32::from(c)
        } else if c == b'~' {
            -2
        } else {
            i32::from(c) + 256
        }
    };

    let mut s1_pos = 0usize;
    let mut s2_pos = 0usize;
    while s1_pos < s1.len() || s2_pos < s2.len() {
        let mut first_diff: Option<Ordering> = None;
        while (s1_pos < s1.len() && !s1[s1_pos].is_ascii_digit())
            || (s2_pos < s2.len() && !s2[s2_pos].is_ascii_digit())
        {
            let o1 = order_val(s1, s1_pos);
            let o2 = order_val(s2, s2_pos);
            if o1 != o2 {
                return o1.cmp(&o2);
            }
            s1_pos += 1;
            s2_pos += 1;
        }
        while s1_pos < s1.len() && s1[s1_pos] == b'0' {
            s1_pos += 1;
        }
        while s2_pos < s2.len() && s2[s2_pos] == b'0' {
            s2_pos += 1;
        }
        while s1_pos < s1.len()
            && s2_pos < s2.len()
            && s1[s1_pos].is_ascii_digit()
            && s2[s2_pos].is_ascii_digit()
        {
            if first_diff.is_none() && s1[s1_pos] != s2[s2_pos] {
                first_diff = Some(s1[s1_pos].cmp(&s2[s2_pos]));
            }
            s1_pos += 1;
            s2_pos += 1;
        }
        if s1_pos < s1.len() && s1[s1_pos].is_ascii_digit() {
            return Ordering::Greater;
        }
        if s2_pos < s2.len() && s2[s2_pos].is_ascii_digit() {
            return Ordering::Less;
        }
        if let Some(d) = first_diff {
            return d;
        }
    }
    Ordering::Equal
}

pub(crate) fn filevercmp(a: &[u8], b: &[u8]) -> Ordering {
    if a.is_empty() {
        return if b.is_empty() { Ordering::Equal } else { Ordering::Less };
    }
    if b.is_empty() {
        return Ordering::Greater;
    }
    if a[0] == b'.' {
        if b[0] != b'.' {
            return Ordering::Less;
        }
        if a == b"." {
            return if b == b"." { Ordering::Equal } else { Ordering::Less };
        }
        if b == b"." {
            return Ordering::Greater;
        }
        if a == b".." {
            return if b == b".." { Ordering::Equal } else { Ordering::Less };
        }
        if b == b".." {
            return Ordering::Greater;
        }
    } else if b[0] == b'.' {
        return Ordering::Greater;
    }

    let apref = file_prefixlen(a);
    let bpref = file_prefixlen(b);
    let one_pass_only = apref == a.len() && bpref == b.len();
    let res = verrevcmp(&a[..apref], &b[..bpref]);
    if res != Ordering::Equal || one_pass_only {
        res
    } else {
        verrevcmp(a, b)
    }
}

fn filter_key_bytes(s: &[u8], opts: &KeyOpts) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    for &b in s {
        match opts.ignore {
            Some(IgnoreMode::NonDictionary) => {
                if !(b.is_ascii_alphanumeric() || is_blank(b)) {
                    continue;
                }
            }
            Some(IgnoreMode::NonPrinting) => {
                if !(0x20..=0x7e).contains(&b) {
                    continue;
                }
            }
            None => {}
        }
        if opts.ignore_case {
            out.push(b.to_ascii_uppercase());
        } else {
            out.push(b);
        }
    }
    out
}

fn siphash24(k0: u64, k1: u64, data: &[u8]) -> u64 {
    let mut v0 = k0 ^ 0x736f6d6570736575;
    let mut v1 = k1 ^ 0x646f72616e646f6d;
    let mut v2 = k0 ^ 0x6c7967656e657261;
    let mut v3 = k1 ^ 0x7465646279746573;

    let sipround = |v0: &mut u64, v1: &mut u64, v2: &mut u64, v3: &mut u64| {
        *v0 = v0.wrapping_add(*v1);
        *v1 = v1.rotate_left(13) ^ *v0;
        *v0 = v0.rotate_left(32);
        *v2 = v2.wrapping_add(*v3);
        *v3 = v3.rotate_left(16) ^ *v2;
        *v0 = v0.wrapping_add(*v3);
        *v3 = v3.rotate_left(21) ^ *v0;
        *v2 = v2.wrapping_add(*v1);
        *v1 = v1.rotate_left(17) ^ *v2;
        *v2 = v2.rotate_left(32);
    };

    let full_blocks = data.len() / 8;
    for blk in 0..full_blocks {
        let i = blk * 8;
        let m = u64::from_le_bytes([
            data[i],
            data[i + 1],
            data[i + 2],
            data[i + 3],
            data[i + 4],
            data[i + 5],
            data[i + 6],
            data[i + 7],
        ]);
        v3 ^= m;
        for _ in 0..2 {
            sipround(&mut v0, &mut v1, &mut v2, &mut v3);
        }
        v0 ^= m;
    }

    let mut b = ((data.len() as u64) & 0xff) << 56;
    let tail = &data[full_blocks * 8..];
    for (idx, &byte) in tail.iter().enumerate() {
        b |= u64::from(byte) << (idx * 8);
    }
    v3 ^= b;
    for _ in 0..2 {
        sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    }
    v0 ^= b;
    v2 ^= 0xff;
    for _ in 0..4 {
        sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    }
    v0 ^ v1 ^ v2 ^ v3
}

fn random_digest(seed: [u8; 16], key: &[u8]) -> [u8; 16] {
    let k0 = u64::from_le_bytes(seed[0..8].try_into().unwrap_or([0; 8]));
    let k1 = u64::from_le_bytes(seed[8..16].try_into().unwrap_or([0; 8]));
    let h0 = siphash24(k0, k1, key);
    let h1 = siphash24(k1 ^ 0x9e3779b97f4a7c15, k0 ^ 0xbf58476d1ce4e5b9, key);
    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&h0.to_be_bytes());
    out[8..].copy_from_slice(&h1.to_be_bytes());
    out
}

fn locale_text_cmp(a: &[u8], b: &[u8], locale: LocaleKind, ignore_case: bool) -> Ordering {
    if locale == LocaleKind::Posix || locale == LocaleKind::EucJp {
        if !ignore_case {
            return a.cmp(b);
        }
        return a
            .iter()
            .map(u8::to_ascii_uppercase)
            .cmp(b.iter().map(u8::to_ascii_uppercase));
    }
    let collect_alnum = |s: &[u8]| -> Vec<(char, char)> {
        let mut res = Vec::new();
        let mut i = 0;
        while i < s.len() {
            let (ch, len) = if locale == LocaleKind::Utf8 {
                decode_utf8_char(&s[i..]).unwrap_or((char::from(s[i]), 1))
            } else {
                (char::from(s[i]), 1)
            };
            i += len;
            if ch.is_alphanumeric() {
                res.push((ch.to_ascii_lowercase(), ch));
            }
        }
        res
    };
    let ka = collect_alnum(a);
    let kb = collect_alnum(b);
    for ((la, _), (lb, _)) in ka.iter().zip(kb.iter()) {
        if la != lb {
            return la.cmp(lb);
        }
    }
    if ka.len() != kb.len() {
        return ka.len().cmp(&kb.len());
    }
    if !ignore_case {
        for ((_, ca), (_, cb)) in ka.iter().zip(kb.iter()) {
            if ca != cb {
                return ca.is_uppercase().cmp(&cb.is_uppercase());
            }
        }
    }
    a.cmp(b)
}

#[derive(Clone, Copy)]
struct SortEnv {
    locale: LocaleKind,
    dec_pt: u8,
    thou_sep: Option<u8>,
    is_french: bool,
    rand_seed: [u8; 16],
}

fn compare_single_key(sa: &[u8], sb: &[u8], opts: &KeyOpts, env: &SortEnv) -> Ordering {
    let ord = if opts.numeric {
        strnum_cmp(sa, sb, env.dec_pt, env.thou_sep, false).0
    } else if opts.human_numeric {
        strnum_cmp(sa, sb, env.dec_pt, env.thou_sep, true).0
    } else if opts.general_numeric {
        general_num_cmp(sa, sb, env.dec_pt).0
    } else if opts.month {
        month_rank(sa, env.locale, env.is_french, env.dec_pt)
            .0
            .cmp(&month_rank(sb, env.locale, env.is_french, env.dec_pt).0)
    } else if opts.version {
        filevercmp(sa, sb)
    } else if opts.random {
        let fa = filter_key_bytes(sa, opts);
        let fb = filter_key_bytes(sb, opts);
        if fa == fb {
            Ordering::Equal
        } else {
            random_digest(env.rand_seed, &fa).cmp(&random_digest(env.rand_seed, &fb))
        }
    } else if opts.ignore.is_some() || opts.ignore_case {
        let fa = filter_key_bytes(sa, opts);
        let fb = filter_key_bytes(sb, opts);
        locale_text_cmp(&fa, &fb, env.locale, false)
    } else {
        locale_text_cmp(sa, sb, env.locale, false)
    };
    if opts.reverse { ord.reverse() } else { ord }
}

fn compare_lines(
    a: &[u8],
    b: &[u8],
    keys: &[KeyField],
    global: &KeyOpts,
    tab: Option<u8>,
    disable_last_resort: bool,
    env: &SortEnv,
) -> Ordering {
    if keys.is_empty() {
        let ord = compare_single_key(a, b, global, env);
        if ord != Ordering::Equal || disable_last_resort {
            return ord;
        }
    } else {
        for kf in keys {
            let (as_, ae) = find_field_bounds(a, tab, kf);
            let (bs_, be) = find_field_bounds(b, tab, kf);
            let ord = compare_single_key(&a[as_..ae], &b[bs_..be], &kf.opts, env);
            if ord != Ordering::Equal {
                return ord;
            }
        }
        if disable_last_resort {
            return Ordering::Equal;
        }
    }
    let last_ord = locale_text_cmp(a, b, env.locale, false);
    if global.reverse { last_ord.reverse() } else { last_ord }
}

fn is_wide_char(ch: char) -> bool {
    let c = ch as u32;
    matches!(
        c,
        0x1100..=0x115f
            | 0x2e80..=0xa4cf
            | 0xac00..=0xd7a3
            | 0xf900..=0xfaff
            | 0xfe10..=0xfe6f
            | 0xff00..=0xff60
            | 0xffe0..=0xffe6
            | 0x20000..=0x3fffd
    )
}

fn debug_width(slice: &[u8], locale: LocaleKind) -> usize {
    let mut width = 0usize;
    let mut i = 0usize;
    while i < slice.len() {
        if slice[i] == b'\t' {
            width += 1;
            i += 1;
            continue;
        }
        if locale == LocaleKind::Utf8 {
            if let Some((ch, len)) = decode_utf8_char(&slice[i..]) {
                i += len;
                let cp = ch as u32;
                if cp < 0x20 || cp == 0x7f || (0x80..=0x9f).contains(&cp) {
                    continue;
                }
                width += if is_wide_char(ch) { 2 } else { 1 };
                continue;
            }
        }
        let b = slice[i];
        i += 1;
        if b < 0x20 || b == 0x7f {
            continue;
        }
        width += 1;
    }
    width
}

fn format_debug_line(
    out: &mut Vec<u8>,
    line: &[u8],
    keys: &[KeyField],
    _global: &KeyOpts,
    tab: Option<u8>,
    disable_last_resort: bool,
    env: &SortEnv,
) {
    for &b in line {
        out.push(if b == b'\t' { b'>' } else { b });
    }
    out.push(b'\n');

    let emit_span = |buf: &mut Vec<u8>, beg: usize, lim: usize| {
        let off = debug_width(&line[..beg], env.locale);
        let w = if beg < lim {
            debug_width(&line[beg..lim], env.locale)
        } else {
            0
        };
        buf.resize(buf.len() + off, b' ');
        if w == 0 {
            buf.extend_from_slice(b"^ no match for key\n");
        } else {
            buf.resize(buf.len() + w, b'_');
            buf.push(b'\n');
        }
    };

    if keys.is_empty() {
        emit_span(out, 0, line.len());
        return;
    }

    for kf in keys {
        let mut beg = if kf.sword == usize::MAX {
            0
        } else {
            find_field_bounds(line, tab, kf).0
        };
        let mut lim = if kf.eword.is_some() {
            find_field_bounds(line, tab, kf).1.max(beg)
        } else {
            line.len()
        };

        if (kf.opts.ignore_blanks_start && kf.sword == usize::MAX)
            || kf.opts.month
            || kf.opts.is_numeric_mode()
        {
            while beg < lim && is_blank(line[beg]) {
                beg += 1;
            }
            let tighter_lim = if lim <= beg {
                beg
            } else if kf.opts.month {
                let (rank, mlen) = month_rank(&line[beg..lim], env.locale, env.is_french, env.dec_pt);
                if rank == 0 { beg } else { beg + mlen }
            } else if kf.opts.general_numeric {
                let (_, g_end, _, ok, _) = general_num_cmp(&line[beg..lim], &[], env.dec_pt);
                if ok { beg + g_end } else { beg }
            } else if kf.opts.numeric || kf.opts.human_numeric {
                let (_, n_end, _, has_digits, _) =
                    strnum_cmp(&line[beg..lim], &[], env.dec_pt, env.thou_sep, kf.opts.human_numeric);
                if has_digits { beg + n_end } else { beg }
            } else {
                lim
            };
            lim = tighter_lim;
        }
        emit_span(out, beg, lim);
    }

    if !disable_last_resort {
        emit_span(out, 0, line.len());
    }
}

fn is_known_locale_name(raw: &[u8]) -> bool {
    if raw.is_empty()
        || raw == b"C"
        || raw == b"POSIX"
        || raw.eq_ignore_ascii_case(b"C.UTF-8")
        || raw.eq_ignore_ascii_case(b"C.utf8")
    {
        return true;
    }
    if let Some((lang, rest)) = raw.iter().position(|&b| b == b'_').map(|p| (&raw[..p], &raw[p + 1..])) {
        if (lang.len() == 2 || lang.len() == 3) && lang.iter().all(u8::is_ascii_lowercase) {
            return rest.len() >= 2 && rest[0].is_ascii_uppercase() && rest[1].is_ascii_uppercase();
        }
    }
    false
}

fn format_obsolescent_pair(
    sword_raw: usize,
    schar_raw: usize,
    eword_info: Option<(usize, bool)>,
    _echar: usize,
) -> (Vec<u8>, Vec<u8>) {
    let sw_disp = if sword_raw == usize::MAX { 0 } else { sword_raw };
    let _ = schar_raw;
    let mut obuf = format!("+{sw_disp}").into_bytes();
    let mut nbuf = format!("-k {}", sw_disp + 1).into_bytes();
    if let Some((ew, _echar_was_zero)) = eword_info {
        let orig_ew_plus1 = ew + 1;
        obuf.extend_from_slice(format!(" -{orig_ew_plus1}").as_bytes());
        let nk_end = ew + 1;
        nbuf.extend_from_slice(format!(",{nk_end}").as_bytes());
    }
    (obuf, nbuf)
}

fn emit_debug_warnings(
    program_name: &[u8],
    keys: &[KeyField],
    global: KeyOpts,
    gkey_only: bool,
    tab: Option<u8>,
    unique_or_stable: bool,
    env: &SortEnv,
    sys: &mut dyn Sys,
) {
    let lc_all = sys.env_var(b"LC_ALL").filter(|v| !v.is_empty());
    let lc_collate = sys.env_var(b"LC_COLLATE").filter(|v| !v.is_empty());
    let lang = sys.env_var(b"LANG").filter(|v| !v.is_empty());
    let eff_collate = lc_all.clone().or(lc_collate).or_else(|| lang.clone());

    let locale_bad = eff_collate
        .as_deref()
        .is_some_and(|v| !is_known_locale_name(v))
        || lc_all.as_deref().is_some_and(|v| !is_known_locale_name(v));
    if locale_bad {
        emit_stderr(sys, &format_error(program_name, None, b"failed to set locale"));
    }

    let eff_bytes = eff_collate.unwrap_or_else(|| b"C".to_vec());
    if env.locale == LocaleKind::Posix || eff_bytes == b"C" || eff_bytes == b"POSIX" {
        emit_stderr(
            sys,
            &format_error(
                program_name,
                None,
                b"text ordering performed using simple byte comparison",
            ),
        );
    } else {
        let mut m = Vec::from(&b"text ordering performed using "[..]);
        m.extend_from_slice(&quote_locale(&eff_bytes, env.locale));
        m.extend_from_slice(b" sorting rules");
        emit_stderr(sys, &format_error(program_name, None, &m));
    }

    let mut ugkey = global;
    let mut basic_numeric_field = false;
    let mut general_numeric_field = false;
    let mut basic_numeric_field_span = false;
    let mut general_numeric_field_span = false;

    for (idx, kf) in keys.iter().enumerate() {
        let keynum = idx + 1;
        if kf.opts.general_numeric {
            general_numeric_field = true;
        } else if kf.opts.numeric || kf.opts.human_numeric {
            basic_numeric_field = true;
        }

        if let Some((sw_raw, ew_info)) = kf.traditional {
            let (obuf, nbuf) = format_obsolescent_pair(sw_raw, kf.schar, ew_info, kf.echar);
            let mut m = Vec::from(&b"obsolescent key "[..]);
            m.extend_from_slice(&quote_locale(&obuf, env.locale));
            m.extend_from_slice(b" used; consider ");
            m.extend_from_slice(&quote_locale(&nbuf, env.locale));
            m.extend_from_slice(b" instead");
            emit_stderr(sys, &format_error(program_name, None, &m));
        }

        let zero_width = kf.sword != usize::MAX && kf.eword.is_some_and(|ew| ew < kf.sword);
        if zero_width {
            let msg = format!("key {keynum} has zero width and will be ignored");
            emit_stderr(sys, &format_error(program_name, None, msg.as_bytes()));
        }

        let implicit_skip = kf.opts.is_numeric_mode() || kf.opts.month;
        let line_offset = kf.eword == Some(0) && kf.echar != 0;
        if !zero_width
            && !gkey_only
            && tab.is_none()
            && !line_offset
            && ((!kf.opts.ignore_blanks_start && !implicit_skip)
                || (!kf.opts.ignore_blanks_start && kf.schar != 0)
                || (!kf.opts.ignore_blanks_end && kf.echar != 0))
        {
            let msg = format!("leading blanks are significant in key {keynum}; consider also specifying 'b'");
            emit_stderr(sys, &format_error(program_name, None, msg.as_bytes()));
        }

        if !gkey_only && kf.opts.is_numeric_mode() {
            let sw = if kf.sword == usize::MAX { 1 } else { kf.sword + 1 };
            let ew = kf.eword.map_or(0, |w| w + 1);
            if ew == 0 || sw < ew {
                let msg = format!("key {keynum} is numeric and spans multiple fields");
                emit_stderr(sys, &format_error(program_name, None, msg.as_bytes()));
                if kf.opts.general_numeric {
                    general_numeric_field_span = true;
                } else {
                    basic_numeric_field_span = true;
                }
            }
        }

        if ugkey.ignore == kf.opts.ignore {
            ugkey.ignore = None;
        }
        if ugkey.ignore_case && kf.opts.ignore_case {
            ugkey.ignore_case = false;
        }
        if kf.opts.ignore_blanks_start {
            ugkey.ignore_blanks_start = false;
        }
        if kf.opts.ignore_blanks_end {
            ugkey.ignore_blanks_end = false;
        }
        if kf.opts.month {
            ugkey.month = false;
        }
        if kf.opts.numeric {
            ugkey.numeric = false;
        }
        if kf.opts.general_numeric {
            ugkey.general_numeric = false;
        }
        if kf.opts.human_numeric {
            ugkey.human_numeric = false;
        }
        if kf.opts.random {
            ugkey.random = false;
        }
        if kf.opts.version {
            ugkey.version = false;
        }
        if kf.opts.reverse {
            ugkey.reverse = false;
        }
    }

    let mut number_locale_warned = false;
    if basic_numeric_field_span {
        if let Some(tsep) = env.thou_sep {
            let match_tab = match tab {
                None => is_blank(tsep),
                Some(t) => t == tsep,
            };
            if match_tab {
                let mut m = Vec::from(&b"field separator "[..]);
                m.extend_from_slice(&quote_locale(&[tsep], env.locale));
                m.extend_from_slice(b" is treated as a group separator in numbers");
                emit_stderr(sys, &format_error(program_name, None, &m));
                number_locale_warned = true;
            }
        }
    }
    if basic_numeric_field_span || general_numeric_field_span {
        let dec_match = match tab {
            None => env.thou_sep.is_some() && is_blank(env.dec_pt),
            Some(t) => t == env.dec_pt,
        };
        if dec_match {
            let mut m = Vec::from(&b"field separator "[..]);
            m.extend_from_slice(&quote_locale(&[env.dec_pt], env.locale));
            m.extend_from_slice(b" is treated as a decimal point in numbers");
            emit_stderr(sys, &format_error(program_name, None, &m));
            number_locale_warned = true;
        } else if tab == Some(b'-') {
            let mut m = Vec::from(&b"field separator "[..]);
            m.extend_from_slice(&quote_locale(b"-", env.locale));
            m.extend_from_slice(b" is treated as a minus sign in numbers");
            emit_stderr(sys, &format_error(program_name, None, &m));
        } else if general_numeric_field_span && tab == Some(b'+') {
            let mut m = Vec::from(&b"field separator "[..]);
            m.extend_from_slice(&quote_locale(b"+", env.locale));
            m.extend_from_slice(b" is treated as a plus sign in numbers");
            emit_stderr(sys, &format_error(program_name, None, &m));
        }
    }

    if (basic_numeric_field || general_numeric_field) && !number_locale_warned {
        let mut m = Vec::from(&b"numbers use "[..]);
        m.extend_from_slice(&quote_locale(&[env.dec_pt], env.locale));
        m.extend_from_slice(b" as a decimal point in this locale");
        emit_stderr(sys, &format_error(program_name, None, &m));
    }

    if basic_numeric_field && locale_thousands_sep_ignored(sys) {
        emit_stderr(
            sys,
            &format_error(
                program_name,
                None,
                b"the multi-byte number group separator in this locale is not supported",
            ),
        );
    }

    if !ugkey.is_default_compare() || (ugkey.reverse && unique_or_stable && !keys.is_empty()) {
        let mut shown = ugkey;
        if !unique_or_stable {
            shown.reverse = false;
        }
        let opts_str = shown.to_short_opts();
        let mut m = if opts_str.len() == 1 {
            Vec::from(&b"option '-"[..])
        } else {
            Vec::from(&b"options '-"[..] )
        };
        m.extend_from_slice(&opts_str);
        if opts_str.len() == 1 {
            m.extend_from_slice(b"' is ignored");
        } else {
            m.extend_from_slice(b"' are ignored");
        }
        emit_stderr(sys, &format_error(program_name, None, &m));
    }
    if ugkey.reverse && !unique_or_stable && !keys.is_empty() {
        emit_stderr(
            sys,
            &format_error(
                program_name,
                None,
                b"option '-r' only applies to last-resort comparison",
            ),
        );
    }
}

fn parse_size_arg(raw: &[u8]) -> Result<u64, ()> {
    if raw.is_empty() {
        return Err(());
    }
    let mut i = 0usize;
    while i < raw.len() && raw[i].is_ascii_digit() {
        i += 1;
    }
    if i == 0 {
        return Err(());
    }
    let num: u128 = core::str::from_utf8(&raw[..i])
        .map_err(|_| ())?
        .parse()
        .map_err(|_| ())?;
    let suffix = &raw[i..];
    if suffix.is_empty() {
        return Ok(num.saturating_mul(1024).min(u128::from(u64::MAX)) as u64);
    }
    let base: u128 = match suffix {
        b"b" => return Ok(num.min(u128::from(u64::MAX)) as u64),
        b"%" => {
            let v = PHYS_MEM_FALLBACK.saturating_mul(num) / 100;
            return Ok(v.min(u128::from(u64::MAX)) as u64);
        }
        b"k" | b"K" => 1024,
        b"m" | b"M" => 1024u128.pow(2),
        b"g" | b"G" => 1024u128.pow(3),
        b"t" | b"T" => 1024u128.pow(4),
        b"p" | b"P" => 1024u128.pow(5),
        b"e" | b"E" => 1024u128.pow(6),
        b"z" | b"Z" => 1024u128.pow(7),
        b"y" | b"Y" => 1024u128.pow(8),
        b"r" | b"R" => 1024u128.pow(9),
        b"q" | b"Q" => 1024u128.pow(10),
        _ => return Err(()),
    };
    Ok(num.saturating_mul(base).min(u128::from(u64::MAX)) as u64)
}

fn parse_pos2_ver(sys: &dyn Sys) -> i32 {
    if let Some(v) = sys.env_var(b"_POSIX2_VERSION") {
        if let Ok(s) = core::str::from_utf8(&v) {
            if let Ok(n) = s.trim().parse::<i32>() {
                return n;
            }
        }
    }
    200809
}

struct SortConfig {
    global: KeyOpts,
    keys: Vec<KeyField>,
    tab: Option<u8>,
    output_file: Option<Vec<u8>>,
    unique: bool,
    stable: bool,
    zero_term: bool,
    merge_only: bool,
    check_mode: Option<u8>,
    debug: bool,
    files0_from: Option<Vec<u8>>,
    compress_program: Option<Vec<u8>>,
    random_source: Option<Vec<u8>>,
    temp_dirs: Vec<Vec<u8>>,
    sort_size: Option<u64>,
    nmerge: usize,
    operands: Vec<Vec<u8>>,
}

fn resolve_long_opt(raw_name: &[u8]) -> Result<&'static [u8], bool> {
    const LONG_OPTS: [&[u8]; 30] = [
        b"batch-size",
        b"buffer-size",
        b"check",
        b"compress-program",
        b"debug",
        b"dictionary-order",
        b"field-separator",
        b"files0-from",
        b"general-numeric-sort",
        b"help",
        b"human-numeric-sort",
        b"ignore-case",
        b"ignore-leading-blanks",
        b"ignore-nonprinting",
        b"key",
        b"merge",
        b"month-sort",
        b"numeric-sort",
        b"output",
        b"parallel",
        b"random-sort",
        b"random-source",
        b"reverse",
        b"sort",
        b"stable",
        b"temporary-directory",
        b"unique",
        b"version",
        b"version-sort",
        b"zero-terminated",
    ];
    let mut matched: Option<&'static [u8]> = None;
    for &cand in &LONG_OPTS {
        if cand == raw_name {
            return Ok(cand);
        }
        if cand.starts_with(raw_name) {
            if matched.is_some() {
                return Err(true);
            }
            matched = Some(cand);
        }
    }
    matched.ok_or(false)
}

fn emit_usage_error(program_name: &[u8], msg: &[u8], sys: &mut dyn Sys) -> i32 {
    let mut out = format_error(program_name, None, msg);
    append_try_help(&mut out, program_name);
    emit_stderr(sys, &out);
    SORT_FAILURE
}

#[allow(clippy::too_many_lines)]
fn parse_sort_args<'a>(
    program_name: &[u8],
    args: &[&'a [u8]],
    locale: LocaleKind,
    sys: &mut dyn Sys,
) -> Result<Option<SortConfig>, i32> {
    let mut cfg = SortConfig {
        global: KeyOpts::default(),
        keys: Vec::new(),
        tab: None,
        output_file: None,
        unique: false,
        stable: false,
        zero_term: false,
        merge_only: false,
        check_mode: None,
        debug: false,
        files0_from: None,
        compress_program: None,
        random_source: None,
        temp_dirs: Vec::new(),
        sort_size: None,
        nmerge: DEFAULT_NMERGE,
        operands: Vec::new(),
    };

    let posixly_correct = is_posixly_correct(sys);
    let posix_ver = parse_pos2_ver(sys);
    let mut traditional_usage = !(200112..200809).contains(&posix_ver);
    let max_nmerge = sys.get_nofile_cur().saturating_sub(3);

    let bad_arg = |sys: &mut dyn Sys, name: &[u8], arg: &[u8]| -> i32 {
        let mut m = Vec::from(&b"invalid "[..]);
        m.extend_from_slice(name);
        m.extend_from_slice(b" argument ");
        m.extend_from_slice(&quote_locale(arg, locale));
        emit_stderr(sys, &format_error(program_name, None, &m));
        SORT_FAILURE
    };

    let mut i = 0usize;
    let mut stop_opts = false;
    while i < args.len() {
        let arg = args[i];
        i += 1;

        if stop_opts || (posixly_correct && !cfg.operands.is_empty()) {
            if posixly_correct
                && !stop_opts
                && traditional_usage
                && cfg.check_mode.is_none()
                && arg.starts_with(b"-o")
                && (arg.len() > 2 || i < args.len())
            {
                // POSIX traditional -o after first file
            } else {
                cfg.operands.push(arg.to_vec());
                continue;
            }
        }

        if arg == b"--" {
            stop_opts = true;
            continue;
        }

        if arg.starts_with(b"+") {
            let next_minus_pos = args
                .get(i)
                .is_some_and(|a| a.len() >= 2 && a[0] == b'-' && a[1].is_ascii_digit());
            if next_minus_pos && !posixly_correct {
                traditional_usage = true;
            }
            if traditional_usage {
                let mut parsed_key = None;
                if let Some((sw_raw, mut rest)) = parse_field_count(&arg[1..]) {
                    let mut schar = 0usize;
                    let mut ok_s = true;
                    if let Some(after_dot) = rest.strip_prefix(b".") {
                        if let Some((sc, r2)) = parse_field_count(after_dot) {
                            schar = sc;
                            rest = r2;
                        } else {
                            ok_s = false;
                        }
                    }
                    let mut ko = KeyOpts::default();
                    while ok_s && !rest.is_empty() {
                        if !ko.set_ordering_char(rest[0], true, false) {
                            ok_s = false;
                            break;
                        }
                        rest = &rest[1..];
                    }
                    if ok_s {
                        let sword = if sw_raw == 0 && schar == 0 {
                            usize::MAX
                        } else {
                            sw_raw
                        };
                        let mut eword = None;
                        let mut echar = 0usize;
                        let mut ew_info = None;
                        if next_minus_pos {
                            let arg1 = args[i];
                            i += 1;
                            let Some((mut ew, mut r2)) = parse_field_count(&arg1[1..]) else {
                                let mut m = Vec::from(&b"invalid number after '-': invalid count at start of "[..]);
                                m.extend_from_slice(&quote_locale(&arg1[1..], locale));
                                emit_stderr(sys, &format_error(program_name, None, &m));
                                return Err(SORT_FAILURE);
                            };
                            let mut ec = 0usize;
                            if let Some(after_dot) = r2.strip_prefix(b".") {
                                let Some((cval, r3)) = parse_field_count(after_dot) else {
                                    let mut m = Vec::from(&b"invalid number after '.': invalid count at start of "[..]);
                                    m.extend_from_slice(&quote_locale(after_dot, locale));
                                    emit_stderr(sys, &format_error(program_name, None, &m));
                                    return Err(SORT_FAILURE);
                                };
                                ec = cval;
                                r2 = r3;
                            }
                            let echar_was_zero = ec == 0;
                            if ec == 0 && ew > 0 {
                                ew -= 1;
                            }
                            eword = Some(ew);
                            echar = ec;
                            ew_info = Some((ew, echar_was_zero));
                            while !r2.is_empty() {
                                if !ko.set_ordering_char(r2[0], false, true) {
                                    return Err(badfieldspec(
                                        program_name,
                                        arg1,
                                        b"stray character in field spec",
                                        locale,
                                        sys,
                                    ));
                                }
                                r2 = &r2[1..];
                            }
                        }
                        parsed_key = Some(KeyField {
                            sword,
                            schar,
                            eword,
                            echar,
                            opts: ko,
                            traditional: Some((sw_raw, ew_info)),
                        });
                    }
                }
                if let Some(kf) = parsed_key {
                    cfg.keys.push(kf);
                } else {
                    cfg.operands.push(arg.to_vec());
                }
            } else {
                cfg.operands.push(arg.to_vec());
            }
            continue;
        }

        if arg.starts_with(b"--") {
            let (raw_name, inline_val) = match arg[2..].iter().position(|&b| b == b'=') {
                Some(eq) => (&arg[2..2 + eq], Some(&arg[2 + eq + 1..])),
                None => (&arg[2..], None),
            };
            let opt_name = match resolve_long_opt(raw_name) {
                Ok(n) => n,
                Err(true) => {
                    let mut m = Vec::from(&b"option '--"[..]);
                    m.extend_from_slice(raw_name);
                    m.extend_from_slice(b"' is ambiguous");
                    return Err(emit_usage_error(program_name, &m, sys));
                }
                Err(false) => {
                    let mut m = Vec::from(&b"unrecognized option '"[..]);
                    m.extend_from_slice(arg);
                    m.push(b'\'');
                    return Err(emit_usage_error(program_name, &m, sys));
                }
            };
            let allows_arg = matches!(
                opt_name,
                b"check"
                    | b"compress-program"
                    | b"files0-from"
                    | b"key"
                    | b"batch-size"
                    | b"output"
                    | b"random-source"
                    | b"sort"
                    | b"buffer-size"
                    | b"field-separator"
                    | b"temporary-directory"
                    | b"parallel"
            );
            if !allows_arg && inline_val.is_some() {
                let mut m = Vec::from(&b"option '--"[..]);
                m.extend_from_slice(opt_name);
                m.extend_from_slice(b"' doesn't allow an argument");
                return Err(emit_usage_error(program_name, &m, sys));
            }
            let next_req = |name: &[u8], i: &mut usize, inline: Option<&'a [u8]>, sys: &mut dyn Sys| -> Result<&'a [u8], i32> {
                if let Some(v) = inline {
                    Ok(v)
                } else if *i < args.len() {
                    let v = args[*i];
                    *i += 1;
                    Ok(v)
                } else {
                    let mut m = Vec::from(&b"option '--"[..]);
                    m.extend_from_slice(name);
                    m.extend_from_slice(b"' requires an argument");
                    Err(emit_usage_error(program_name, &m, sys))
                }
            };

            match opt_name {
                b"help" => {
                    let text = help_text(program_name);
                    return match write_stdout_checked(sys, program_name, &text, SORT_FAILURE) {
                        Ok(()) => Ok(None),
                        Err(code) => Err(code),
                    };
                }
                b"version" => {
                    let text = format_version("sort", &["Mike Haertel", "Paul Eggert"]);
                    return match write_stdout_checked(sys, program_name, &text, SORT_FAILURE) {
                        Ok(()) => Ok(None),
                        Err(code) => Err(code),
                    };
                }
                b"ignore-leading-blanks" => {
                    cfg.global.ignore_blanks_start = true;
                    cfg.global.ignore_blanks_end = true;
                }
                b"dictionary-order" => cfg.global.ignore = Some(IgnoreMode::NonDictionary),
                b"ignore-case" => cfg.global.ignore_case = true,
                b"general-numeric-sort" => cfg.global.general_numeric = true,
                b"human-numeric-sort" => cfg.global.human_numeric = true,
                b"ignore-nonprinting" => {
                    if cfg.global.ignore.is_none() {
                        cfg.global.ignore = Some(IgnoreMode::NonPrinting);
                    }
                }
                b"month-sort" => cfg.global.month = true,
                b"numeric-sort" => cfg.global.numeric = true,
                b"random-sort" => cfg.global.random = true,
                b"reverse" => cfg.global.reverse = true,
                b"version-sort" => cfg.global.version = true,
                b"stable" => cfg.stable = true,
                b"unique" => cfg.unique = true,
                b"zero-terminated" => cfg.zero_term = true,
                b"merge" => cfg.merge_only = true,
                b"debug" => cfg.debug = true,
                b"check" => {
                    let mode = if let Some(v) = inline_val {
                        match argmatch(v, &CHECK_ENTRIES) {
                            Ok(c) => c,
                            Err(e) => {
                                emit_stderr(
                                    sys,
                                    &format_argmatch_error(program_name, b"--check", v, &CHECK_ENTRIES, e, locale),
                                );
                                return Err(SORT_FAILURE);
                            }
                        }
                    } else {
                        b'c'
                    };
                    if let Some(prev) = cfg.check_mode {
                        if prev != mode {
                            emit_stderr(sys, &format_error(program_name, None, b"options '-cC' are incompatible"));
                            return Err(SORT_FAILURE);
                        }
                    }
                    cfg.check_mode = Some(mode);
                }
                b"compress-program" => {
                    let v = next_req(b"compress-program", &mut i, inline_val, sys)?;
                    if let Some(ref prev) = cfg.compress_program {
                        if prev.as_slice() != v {
                            emit_stderr(sys, &format_error(program_name, None, b"multiple compress programs specified"));
                            return Err(SORT_FAILURE);
                        }
                    } else {
                        cfg.compress_program = Some(v.to_vec());
                    }
                }
                b"files0-from" => {
                    let v = next_req(b"files0-from", &mut i, inline_val, sys)?;
                    cfg.files0_from = Some(v.to_vec());
                }
                b"key" => {
                    let v = next_req(b"key", &mut i, inline_val, sys)?;
                    cfg.keys.push(parse_keydef_checked(program_name, v, locale, sys)?);
                }
                b"batch-size" => {
                    let v = next_req(b"batch-size", &mut i, inline_val, sys)?;
                    if v.is_empty() || !v.iter().all(u8::is_ascii_digit) {
                        return Err(bad_arg(sys, b"--batch-size", v));
                    }
                    let val: u128 = core::str::from_utf8(v).ok().and_then(|s| s.parse().ok()).unwrap_or(u128::MAX);
                    if val < 2 {
                        let _ = bad_arg(sys, b"--batch-size", v);
                        emit_stderr(sys, &format_error(program_name, None, b"minimum --batch-size argument is '2'"));
                        return Err(SORT_FAILURE);
                    }
                    if val > u128::from(max_nmerge) || val > u128::from(u32::MAX) {
                        let mut m = Vec::from(&b"--batch-size argument "[..]);
                        m.extend_from_slice(&quote_locale(v, locale));
                        m.extend_from_slice(b" too large");
                        emit_stderr(sys, &format_error(program_name, None, &m));
                        let m2 = format!("maximum --batch-size argument with current rlimit is {max_nmerge}");
                        emit_stderr(sys, &format_error(program_name, None, m2.as_bytes()));
                        return Err(SORT_FAILURE);
                    }
                    cfg.nmerge = val as usize;
                }
                b"output" => {
                    let v = next_req(b"output", &mut i, inline_val, sys)?;
                    if let Some(ref prev) = cfg.output_file {
                        if prev.as_slice() != v {
                            emit_stderr(sys, &format_error(program_name, None, b"multiple output files specified"));
                            return Err(SORT_FAILURE);
                        }
                    } else {
                        cfg.output_file = Some(v.to_vec());
                    }
                }
                b"random-source" => {
                    let v = next_req(b"random-source", &mut i, inline_val, sys)?;
                    if let Some(ref prev) = cfg.random_source {
                        if prev.as_slice() != v {
                            emit_stderr(sys, &format_error(program_name, None, b"multiple random sources specified"));
                            return Err(SORT_FAILURE);
                        }
                    } else {
                        cfg.random_source = Some(v.to_vec());
                    }
                }
                b"sort" => {
                    let v = next_req(b"sort", &mut i, inline_val, sys)?;
                    match argmatch(v, &SORT_WORD_ENTRIES) {
                        Ok(SortWord::GeneralNumeric) => cfg.global.general_numeric = true,
                        Ok(SortWord::HumanNumeric) => cfg.global.human_numeric = true,
                        Ok(SortWord::Month) => cfg.global.month = true,
                        Ok(SortWord::Numeric) => cfg.global.numeric = true,
                        Ok(SortWord::Random) => cfg.global.random = true,
                        Ok(SortWord::Version) => cfg.global.version = true,
                        Err(e) => {
                            emit_stderr(
                                sys,
                                &format_argmatch_error(program_name, b"--sort", v, &SORT_WORD_ENTRIES, e, locale),
                            );
                            return Err(SORT_FAILURE);
                        }
                    }
                }
                b"buffer-size" => {
                    let v = next_req(b"buffer-size", &mut i, inline_val, sys)?;
                    let Ok(sz) = parse_size_arg(v) else {
                        return Err(bad_arg(sys, b"--buffer-size", v));
                    };
                    let clamped = sz.max(MIN_SORT_SIZE);
                    cfg.sort_size = Some(cfg.sort_size.map_or(clamped, |p| p.max(clamped)));
                }
                b"field-separator" => {
                    let v = next_req(b"field-separator", &mut i, inline_val, sys)?;
                    let newtab = if v.is_empty() {
                        emit_stderr(sys, &format_error(program_name, None, b"empty tab"));
                        return Err(SORT_FAILURE);
                    } else if v.len() == 1 {
                        v[0]
                    } else if v == b"\\0" {
                        0u8
                    } else {
                        let mut m = Vec::from(&b"multi-character tab "[..]);
                        m.extend_from_slice(&quote_locale(v, locale));
                        emit_stderr(sys, &format_error(program_name, None, &m));
                        return Err(SORT_FAILURE);
                    };
                    if cfg.tab.is_some_and(|t| t != newtab) {
                        emit_stderr(sys, &format_error(program_name, None, b"incompatible tabs"));
                        return Err(SORT_FAILURE);
                    }
                    cfg.tab = Some(newtab);
                }
                b"temporary-directory" => {
                    let v = next_req(b"temporary-directory", &mut i, inline_val, sys)?;
                    cfg.temp_dirs.push(v.to_vec());
                }
                b"parallel" => {
                    let v = next_req(b"parallel", &mut i, inline_val, sys)?;
                    if v.is_empty() || !v.iter().all(u8::is_ascii_digit) {
                        return Err(bad_arg(sys, b"--parallel", v));
                    }
                    let val: u128 = core::str::from_utf8(v).ok().and_then(|s| s.parse().ok()).unwrap_or(1);
                    if val == 0 {
                        emit_stderr(sys, &format_error(program_name, None, b"number in parallel must be nonzero"));
                        return Err(SORT_FAILURE);
                    }
                }
                _ => {
                    let mut m = Vec::from(&b"unrecognized option '"[..]);
                    m.extend_from_slice(arg);
                    m.push(b'\'');
                    return Err(emit_usage_error(program_name, &m, sys));
                }
            }
            continue;
        }

        if arg.starts_with(b"-") && arg.len() > 1 {
            let mut j = 1usize;
            while j < arg.len() {
                let c = arg[j];
                j += 1;
                let rest = &arg[j..];
                match c {
                    b'b' | b'd' | b'f' | b'g' | b'h' | b'i' | b'M' | b'n' | b'R' | b'r' | b'V' => {
                        cfg.global.set_ordering_char(c, true, true);
                    }
                    b's' => cfg.stable = true,
                    b'u' => cfg.unique = true,
                    b'z' => cfg.zero_term = true,
                    b'm' => cfg.merge_only = true,
                    b'c' | b'C' => {
                        if let Some(prev) = cfg.check_mode {
                            if prev != c {
                                emit_stderr(sys, &format_error(program_name, None, b"options '-cC' are incompatible"));
                                return Err(SORT_FAILURE);
                            }
                        }
                        cfg.check_mode = Some(c);
                    }
                    b'y' => {
                        if !rest.is_empty() {
                            j = arg.len();
                        } else if i < args.len() && args[i].iter().all(u8::is_ascii_digit) {
                            i += 1;
                        }
                    }
                    b'k' | b'o' | b't' | b'S' | b'T' => {
                        let val = if !rest.is_empty() {
                            j = arg.len();
                            rest
                        } else if i < args.len() {
                            let v = args[i];
                            i += 1;
                            v
                        } else {
                            let msg = format!("option requires an argument -- '{}'", c as char);
                            return Err(emit_usage_error(program_name, msg.as_bytes(), sys));
                        };
                        match c {
                            b'k' => cfg.keys.push(parse_keydef_checked(program_name, val, locale, sys)?),
                            b'o' => {
                                if let Some(ref prev) = cfg.output_file {
                                    if prev.as_slice() != val {
                                        emit_stderr(sys, &format_error(program_name, None, b"multiple output files specified"));
                                        return Err(SORT_FAILURE);
                                    }
                                } else {
                                    cfg.output_file = Some(val.to_vec());
                                }
                            }
                            b't' => {
                                let newtab = if val.is_empty() {
                                    emit_stderr(sys, &format_error(program_name, None, b"empty tab"));
                                    return Err(SORT_FAILURE);
                                } else if val.len() == 1 {
                                    val[0]
                                } else if val == b"\\0" {
                                    0u8
                                } else {
                                    let mut m = Vec::from(&b"multi-character tab "[..]);
                                    m.extend_from_slice(&quote_locale(val, locale));
                                    emit_stderr(sys, &format_error(program_name, None, &m));
                                    return Err(SORT_FAILURE);
                                };
                                if cfg.tab.is_some_and(|t| t != newtab) {
                                    emit_stderr(sys, &format_error(program_name, None, b"incompatible tabs"));
                                    return Err(SORT_FAILURE);
                                }
                                cfg.tab = Some(newtab);
                            }
                            b'S' => {
                                let Ok(sz) = parse_size_arg(val) else {
                                    return Err(bad_arg(sys, b"-S", val));
                                };
                                let clamped = sz.max(MIN_SORT_SIZE);
                                cfg.sort_size = Some(cfg.sort_size.map_or(clamped, |p| p.max(clamped)));
                            }
                            b'T' => cfg.temp_dirs.push(val.to_vec()),
                            _ => {}
                        }
                    }
                    _ => {
                        let msg = format!("invalid option -- '{}'", c as char);
                        return Err(emit_usage_error(program_name, msg.as_bytes(), sys));
                    }
                }
            }
            continue;
        }

        cfg.operands.push(arg.to_vec());
    }

    Ok(Some(cfg))
}

struct TempNode {
    path: Vec<u8>,
    compressed: bool,
}

fn cleanup_temps(temps: &[TempNode], sys: &mut dyn Sys) {
    for t in temps {
        let _ = sys.unlink(&t.path);
    }
}

struct LineStream {
    fd: i32,
    close_on_drop: bool,
    child_pid: Option<i32>,
    buf: Vec<u8>,
    pos: usize,
    eof: bool,
}

impl LineStream {
    fn from_fd(fd: i32, close_on_drop: bool, child_pid: Option<i32>) -> Self {
        Self {
            fd,
            close_on_drop,
            child_pid,
            buf: Vec::with_capacity(8192),
            pos: 0,
            eof: false,
        }
    }

    fn next_line(&mut self, delim: u8, sys: &mut dyn Sys) -> Result<Option<Vec<u8>>, i32> {
        loop {
            if let Some(rel) = self.buf[self.pos..].iter().position(|&b| b == delim) {
                let line = self.buf[self.pos..self.pos + rel].to_vec();
                self.pos += rel + 1;
                if self.pos > 65536 && self.pos * 2 >= self.buf.len() {
                    self.buf.drain(..self.pos);
                    self.pos = 0;
                }
                return Ok(Some(line));
            }
            if self.eof {
                if self.pos < self.buf.len() {
                    let line = self.buf[self.pos..].to_vec();
                    self.pos = self.buf.len();
                    return Ok(Some(line));
                }
                return Ok(None);
            }
            if self.pos > 0 {
                self.buf.drain(..self.pos);
                self.pos = 0;
            }
            let old_len = self.buf.len();
            self.buf.resize(old_len + 8192, 0);
            let rres = if self.fd == 0 {
                sys.read_stdin(&mut self.buf[old_len..])
            } else {
                sys.read_fd(self.fd, &mut self.buf[old_len..])
            };
            match rres {
                Ok(0) => {
                    self.buf.truncate(old_len);
                    self.eof = true;
                }
                Ok(n) => {
                    self.buf.truncate(old_len + n);
                }
                Err(e) => {
                    self.buf.truncate(old_len);
                    return Err(e);
                }
            }
        }
    }

    fn finish(self, sys: &mut dyn Sys) -> Result<(), (bool, i32)> {
        if self.close_on_drop {
            let _ = sys.close_fd(self.fd);
        }
        if let Some(pid) = self.child_pid {
            match sys.wait_filter_child(pid) {
                Ok((false, 0)) => Ok(()),
                Ok((signaled, code)) => Err((signaled, code)),
                Err(e) => Err((false, e)),
            }
        } else {
            Ok(())
        }
    }
}

fn reap_compressor(
    pid: i32,
    prog: Option<&[u8]>,
    locale: LocaleKind,
    program_name: &[u8],
    sys: &mut dyn Sys,
) -> Result<(), i32> {
    match sys.wait_filter_child(pid) {
        Ok((false, 0)) => Ok(()),
        Ok(_) => {
            let p = prog.unwrap_or(b"compress");
            let mut m = quote_shell_escape_always(p, locale);
            m.extend_from_slice(b" [-d] terminated abnormally");
            emit_stderr(sys, &format_error(program_name, None, &m));
            Err(SORT_FAILURE)
        }
        Err(e) => {
            let p = prog.unwrap_or(b"compress");
            let mut m = Vec::from(&b"waiting for "[..]);
            m.extend_from_slice(&quote_shell_escape_always(p, locale));
            m.extend_from_slice(b" [-d]");
            emit_stderr(sys, &format_error(program_name, Some(e), &m));
            Err(SORT_FAILURE)
        }
    }
}

#[derive(Clone)]
enum MergeSource {
    File(Vec<u8>),
    Temp { path: Vec<u8>, compressed: bool },
}

fn open_merge_source(
    src: &MergeSource,
    compress_program: Option<&[u8]>,
    sys: &mut dyn Sys,
) -> Result<LineStream, (i32, Vec<u8>, bool /*comp_fail*/)> {
    match src {
        MergeSource::File(path) => {
            if path == b"-" {
                Ok(LineStream::from_fd(0, false, None))
            } else {
                match sys.open_file_read(path) {
                    Ok(fd) => Ok(LineStream::from_fd(fd, true, None)),
                    Err(e) => Err((e, path.clone(), false)),
                }
            }
        }
        MergeSource::Temp { path, compressed } => {
            let fd = sys.open_file_read(path).map_err(|e| (e, path.clone(), false))?;
            if *compressed {
                if let Some(prog) = compress_program {
                    match sys.spawn_sort_compressor(prog, fd, true) {
                        Ok((pfd, pid)) => {
                            let _ = sys.close_fd(fd);
                            return Ok(LineStream::from_fd(pfd, true, Some(pid)));
                        }
                        Err(e) => {
                            let _ = sys.close_fd(fd);
                            return Err((e, prog.to_vec(), true));
                        }
                    }
                }
            }
            Ok(LineStream::from_fd(fd, true, None))
        }
    }
}

fn create_temp_node(
    temp_dirs: &[Vec<u8>],
    temp_idx: &mut usize,
    compress_program: Option<&[u8]>,
    last_comp_err: &mut i32,
    sigpipe_was_default: &mut Option<bool>,
    program_name: &[u8],
    locale: LocaleKind,
    emit_on_emfile: bool,
    sys: &mut dyn Sys,
) -> Result<(TempNode, i32 /*write_fd*/, Option<i32> /*pid*/, Option<i32> /*raw_temp_fd*/), i32> {
    let _ = sigpipe_was_default.get_or_insert_with(|| sys.ignore_sigpipe_checked());
    let dir = &temp_dirs[*temp_idx % temp_dirs.len()];
    *temp_idx += 1;
    let (temp_fd, path) = sys.create_sort_temp_file(dir).map_err(|e| {
        if e != EMFILE || emit_on_emfile {
            let mut m = Vec::from(&b"cannot create temporary file in "[..]);
            m.extend_from_slice(&quote_locale(dir, locale));
            emit_stderr(sys, &format_error(program_name, Some(e), &m));
        }
        e
    })?;
    if let Some(prog) = compress_program {
        match sys.spawn_sort_compressor(prog, temp_fd, false) {
            Ok((pfd, pid)) => {
                let _ = sys.close_fd(temp_fd);
                return Ok((
                    TempNode { path, compressed: true },
                    pfd,
                    Some(pid),
                    None,
                ));
            }
            Err(e) => {
                if e != *last_comp_err {
                    let mut m = Vec::from(&b"could not run compress program "[..]);
                    m.extend_from_slice(&quote_shell_escape_always(prog, locale));
                    emit_stderr(sys, &format_error(program_name, Some(e), &m));
                    *last_comp_err = e;
                }
            }
        }
    }
    Ok((
        TempNode { path, compressed: false },
        temp_fd,
        None,
        None,
    ))
}

fn same_output_file(a: &[u8], b: &[u8], sys: &dyn Sys) -> bool {
    if a == b {
        return true;
    }
    let sa = if a == b"-" {
        sys.fstat_fd(0)
    } else {
        sys.stat(a, true)
    };
    if let (Ok(sa), Ok(sb)) = (sa, sys.stat(b, true)) {
        return sa.dev == sb.dev && sa.ino == sb.ino;
    }
    false
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn merge_streams_to_fd(
    mut streams: Vec<LineStream>,
    out_fd: i32,
    is_final_output: bool,
    delim: u8,
    unique: bool,
    keys: &[KeyField],
    global: &KeyOpts,
    tab: Option<u8>,
    disable_last_resort: bool,
    debug: bool,
    compress_program: Option<&[u8]>,
    program_name: &[u8],
    env: &SortEnv,
    sys: &mut dyn Sys,
) -> Result<(), (i32, bool /*already_reported*/)> {
    let mut first_err: Option<(i32, bool)> = None;
    let mut heads: Vec<Option<Vec<u8>>> = Vec::with_capacity(streams.len());
    for s in &mut streams {
        match s.next_line(delim, sys) {
            Ok(l) => heads.push(l),
            Err(e) => {
                first_err = Some((e, false));
                break;
            }
        }
    }

    let mut out_buf: Vec<u8> = Vec::with_capacity(65536);
    let mut prev_emitted: Option<Vec<u8>> = None;

    if first_err.is_none() {
        loop {
            let mut best_idx: Option<usize> = None;
            for idx in 0..heads.len() {
                let Some(ref cand) = heads[idx] else {
                    continue;
                };
                match best_idx {
                    None => best_idx = Some(idx),
                    Some(bi) => {
                        let best = heads[bi].as_deref().unwrap_or(&[]);
                        if compare_lines(cand, best, keys, global, tab, disable_last_resort, env) == Ordering::Less {
                            best_idx = Some(idx);
                        }
                    }
                }
            }
            let Some(bi) = best_idx else {
                break;
            };
            let line = heads[bi].take().unwrap_or_default();
            match streams[bi].next_line(delim, sys) {
                Ok(l) => heads[bi] = l,
                Err(e) => {
                    first_err = Some((e, false));
                    break;
                }
            }

            let mut emit_this = true;
            if unique {
                if let Some(ref prev) = prev_emitted {
                    if compare_lines(prev, &line, keys, global, tab, true, env) == Ordering::Equal {
                        emit_this = false;
                    }
                }
            }
            if emit_this {
                if is_final_output && debug {
                    format_debug_line(&mut out_buf, &line, keys, global, tab, disable_last_resort, env);
                } else {
                    out_buf.extend_from_slice(&line);
                    out_buf.push(delim);
                }
                if unique {
                    prev_emitted = Some(line);
                }
                if out_buf.len() >= 65536 {
                    let wres = if out_fd == 1 {
                        sys.write_stdout(&out_buf)
                    } else {
                        sys.write_fd(out_fd, &out_buf)
                    };
                    if let Err(e) = wres {
                        first_err = Some((e, false));
                        break;
                    }
                    out_buf.clear();
                }
            }
        }
    }

    if first_err.is_none() && !out_buf.is_empty() {
        let wres = if out_fd == 1 {
            sys.write_stdout(&out_buf)
        } else {
            sys.write_fd(out_fd, &out_buf)
        };
        if let Err(e) = wres {
            first_err = Some((e, false));
        }
    }

    for s in streams {
        if s.finish(sys).is_err() && first_err.is_none() {
            let p = compress_program.unwrap_or(b"compress");
            let mut m = quote_shell_escape_always(p, env.locale);
            m.extend_from_slice(b" [-d] terminated abnormally");
            emit_stderr(sys, &format_error(program_name, None, &m));
            first_err = Some((SORT_FAILURE, true));
        }
    }
    match first_err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

fn emit_open_failed(program_name: &[u8], path: &[u8], errno: i32, locale: LocaleKind, sys: &mut dyn Sys) -> i32 {
    let mut msg = Vec::from(&b"open failed: "[..]);
    msg.extend_from_slice(&quote_shell_escape(path, locale));
    emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
    SORT_FAILURE
}

#[allow(clippy::too_many_lines)]
pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    sys.reset_sigchld_default();
    let locale = current_locale(sys);
    let dec_pt = locale_decimal_point(sys);
    let thou_sep = locale_thousands_sep(sys);
    let lc_time_raw = sys
        .env_var(b"LC_ALL")
        .filter(|v| !v.is_empty())
        .or_else(|| sys.env_var(b"LC_TIME").filter(|v| !v.is_empty()))
        .or_else(|| sys.env_var(b"LANG").filter(|v| !v.is_empty()));
    let is_french = lc_time_raw.as_deref().is_some_and(|v| v.starts_with(b"fr_"));

    let mut cfg = match parse_sort_args(program_name, args, locale, sys) {
        Ok(Some(c)) => c,
        Ok(None) => return 0,
        Err(code) => return code,
    };

    if let Some(chk) = cfg.check_mode {
        if cfg.output_file.is_some() {
            let msg = format!("options '-{}o' are incompatible", chk as char);
            emit_stderr(sys, &format_error(program_name, None, msg.as_bytes()));
            return SORT_FAILURE;
        }
    }

    let gkey_only = cfg.keys.is_empty() && !cfg.global.is_default_compare();
    if cfg.keys.is_empty() && !cfg.global.is_default_compare() {
        cfg.keys.push(KeyField {
            sword: usize::MAX,
            schar: 0,
            eword: None,
            echar: 0,
            opts: cfg.global,
            traditional: None,
        });
    } else {
        for kf in &mut cfg.keys {
            if kf.opts.is_default_compare() && !kf.opts.reverse {
                kf.opts = cfg.global;
            }
        }
    }

    for kf in &cfg.keys {
        if kf.opts.incompatible_count() > 1 {
            let mut stripped = kf.opts;
            stripped.ignore_blanks_start = false;
            stripped.ignore_blanks_end = false;
            stripped.reverse = false;
            let mut msg = Vec::from(&b"options '-"[..]);
            msg.extend_from_slice(&stripped.to_short_opts());
            msg.extend_from_slice(b"' are incompatible");
            emit_stderr(sys, &format_error(program_name, None, &msg));
            return SORT_FAILURE;
        }
    }

    let need_random = cfg.global.random || cfg.keys.iter().any(|k| k.opts.random);
    let mut rand_seed = [0u8; 16];
    if need_random {
        if let Some(ref rs_path) = cfg.random_source {
            let fd = match sys.open_file_read(rs_path) {
                Ok(fd) => fd,
                Err(e) => return emit_open_failed(program_name, rs_path, e, locale, sys),
            };
            let mut filled = 0usize;
            while filled < rand_seed.len() {
                match sys.read_fd(fd, &mut rand_seed[filled..]) {
                    Ok(0) => {
                        let _ = sys.close_fd(fd);
                        let mut m = quote_shell_escape(rs_path, locale);
                        m.extend_from_slice(b": end of file");
                        emit_stderr(sys, &format_error(program_name, None, &m));
                        return SORT_FAILURE;
                    }
                    Ok(n) => filled += n,
                    Err(e) => {
                        let _ = sys.close_fd(fd);
                        return emit_open_failed(program_name, rs_path, e, locale, sys);
                    }
                }
            }
            let _ = sys.close_fd(fd);
        } else if sys.get_random_bytes(&mut rand_seed).is_err() {
            let (s, ns) = sys.clock_gettime_id(1).unwrap_or((1, 2));
            let mix = (sys.getpid() as u64) ^ (s as u64).rotate_left(19) ^ (ns as u64);
            rand_seed[..8].copy_from_slice(&mix.to_ne_bytes());
            rand_seed[8..].copy_from_slice(&mix.rotate_right(13).to_ne_bytes());
        }
    }

    let env = SortEnv {
        locale,
        dec_pt,
        thou_sep,
        is_french,
        rand_seed,
    };

    if cfg.temp_dirs.is_empty() {
        let dir = sys
            .env_var(b"TMPDIR")
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| b"/tmp".to_vec());
        cfg.temp_dirs.push(dir);
    }

    let disable_last_resort = cfg.stable || cfg.unique;
    if cfg.debug {
        emit_debug_warnings(
            program_name,
            &cfg.keys,
            cfg.global,
            gkey_only,
            cfg.tab,
            disable_last_resort,
            &env,
            sys,
        );
    }

    let files: Vec<Vec<u8>> = if let Some(ref f0) = cfg.files0_from {
        if !cfg.operands.is_empty() {
            let mut m = Vec::from(&b"extra operand "[..]);
            m.extend_from_slice(&quote_shell_escape_always(&cfg.operands[0], locale));
            emit_stderr(sys, &format_error(program_name, None, &m));
            let help_note = format!(
                "file operands cannot be combined with --files0-from\nTry '{}' --help for more information.\n",
                core::str::from_utf8(program_name).unwrap_or("sort")
            );
            let mut note = b"file operands cannot be combined with --files0-from\nTry '".to_vec();
            note.extend_from_slice(program_name);
            note.extend_from_slice(b" --help' for more information.\n");
            let _ = help_note;
            emit_stderr(sys, &note);
            return SORT_FAILURE;
        }
        let data = if f0 == b"-" {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 8192];
            loop {
                match sys.read_stdin(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    Err(e) => {
                        let mut m = Vec::from(&b"cannot read file names from "[..]);
                        m.extend_from_slice(&quote_shell_escape_always(f0, locale));
                        emit_stderr(sys, &format_error(program_name, Some(e), &m));
                        return SORT_FAILURE;
                    }
                }
            }
            buf
        } else {
            match sys.read_file(f0) {
                Ok(d) => d,
                Err(e) => return emit_open_failed(program_name, f0, e, locale, sys),
            }
        };
        if data.is_empty() {
            let mut m = Vec::from(&b"no input from "[..]);
            m.extend_from_slice(&quote_shell_escape_always(f0, locale));
            emit_stderr(sys, &format_error(program_name, None, &m));
            return SORT_FAILURE;
        }
        let trimmed = data.strip_suffix(&[0]).unwrap_or(&data);
        let mut parsed_files = Vec::new();
        for (idx, part) in trimmed.split(|&b| b == 0).enumerate() {
            if f0 == b"-" && part == b"-" {
                emit_stderr(
                    sys,
                    &format_error(
                        program_name,
                        None,
                        b"when reading file names from standard input, no file name of '-' allowed",
                    ),
                );
                return SORT_FAILURE;
            }
            if part.is_empty() {
                let mut m = quote_shell_escape(f0, locale);
                m.extend_from_slice(format!(":{}: invalid zero-length file name", idx + 1).as_bytes());
                emit_stderr(sys, &format_error(program_name, None, &m));
                return SORT_FAILURE;
            }
            parsed_files.push(part.to_vec());
        }
        parsed_files
    } else if cfg.operands.is_empty() {
        alloc::vec![b"-".to_vec()]
    } else {
        cfg.operands.clone()
    };

    let delim = if cfg.zero_term { 0u8 } else { b'\n' };

    if let Some(chk) = cfg.check_mode {
        let check_quiet = chk == b'C';
        let mut prev_line: Option<Vec<u8>> = None;
        for f in &files {
            let Ok(mut stream) = open_merge_source(&MergeSource::File(f.clone()), None, sys) else {
                let err = sys.open_file_read(f).err().unwrap_or(2);
                let mut m = Vec::from(&b"cannot read: "[..]);
                m.extend_from_slice(f);
                emit_stderr(sys, &format_error(program_name, Some(err), &m));
                return SORT_FAILURE;
            };
            let mut line_no = 0usize;
            loop {
                match stream.next_line(delim, sys) {
                    Ok(None) => break,
                    Ok(Some(line)) => {
                        line_no += 1;
                        if let Some(ref prev) = prev_line {
                            let ord = compare_lines(
                                prev,
                                &line,
                                &cfg.keys,
                                &cfg.global,
                                cfg.tab,
                                disable_last_resort,
                                &env,
                            );
                            let bad = if cfg.unique {
                                ord != Ordering::Less
                            } else {
                                ord == Ordering::Greater
                            };
                            if bad {
                                if !check_quiet {
                                    let mut msg = quote_shell_escape(f, locale);
                                    msg.extend_from_slice(format!(":{line_no}: disorder: ").as_bytes());
                                    msg.extend_from_slice(&line);
                                    emit_stderr(sys, &format_error(program_name, None, &msg));
                                }
                                stream.finish(sys).ok();
                                return 1;
                            }
                        }
                        prev_line = Some(line);
                    }
                    Err(e) => {
                        let mut m = Vec::from(&b"read failed: "[..]);
                        m.extend_from_slice(f);
                        emit_stderr(sys, &format_error(program_name, Some(e), &m));
                        stream.finish(sys).ok();
                        return SORT_FAILURE;
                    }
                }
            }
            stream.finish(sys).ok();
        }
        return 0;
    }

    let mut temp_nodes: Vec<TempNode> = Vec::new();
    let mut temp_idx = 0usize;
    let mut last_comp_err = 0i32;
    let mut sigpipe_was_default: Option<bool> = None;

    let mut merge_queue: Vec<MergeSource> = if cfg.merge_only {
        files.iter().map(|f| MergeSource::File(f.clone())).collect()
    } else {
        const DEFAULT_SORT_MEM_BUDGET: usize = 32 * 1024 * 1024;
        let limit = (cfg.sort_size.unwrap_or(DEFAULT_SORT_MEM_BUDGET as u64) as usize).max(1);
        let mut chunk_lines: Vec<Vec<u8>> = Vec::new();
        let mut chunk_bytes = 0usize;

        let flush_chunk_to_temp = |lines: &mut Vec<Vec<u8>>,
                                   temp_nodes: &mut Vec<TempNode>,
                                   temp_idx: &mut usize,
                                   last_comp_err: &mut i32,
                                   sigpipe_was_default: &mut Option<bool>,
                                   sys: &mut dyn Sys|
         -> Result<MergeSource, i32> {
            lines.sort_by(|a, b| {
                compare_lines(a, b, &cfg.keys, &cfg.global, cfg.tab, disable_last_resort, &env)
            });
            let (node, wfd, child_pid, _) = create_temp_node(
                &cfg.temp_dirs,
                temp_idx,
                cfg.compress_program.as_deref(),
                last_comp_err,
                sigpipe_was_default,
                program_name,
                locale,
                true,
                sys,
            )?;
            let mut buf = Vec::with_capacity(65536);
            let mut prev: Option<Vec<u8>> = None;
            for line in lines.drain(..) {
                if cfg.unique {
                    if let Some(ref p) = prev {
                        if compare_lines(p, &line, &cfg.keys, &cfg.global, cfg.tab, true, &env) == Ordering::Equal {
                            continue;
                        }
                    }
                    prev = Some(line.clone());
                }
                buf.extend_from_slice(&line);
                buf.push(delim);
                if buf.len() >= 65536 {
                    if let Err(e) = sys.write_fd(wfd, &buf) {
                        let _ = sys.close_fd(wfd);
                        if let Some(pid) = child_pid {
                            let _ = reap_compressor(pid, cfg.compress_program.as_deref(), locale, program_name, sys);
                        }
                        return Err(e);
                    }
                    buf.clear();
                }
            }
            if !buf.is_empty() {
                if let Err(e) = sys.write_fd(wfd, &buf) {
                    let _ = sys.close_fd(wfd);
                    if let Some(pid) = child_pid {
                        let _ = reap_compressor(pid, cfg.compress_program.as_deref(), locale, program_name, sys);
                    }
                    return Err(e);
                }
            }
            let _ = sys.close_fd(wfd);
            if let Some(pid) = child_pid {
                reap_compressor(pid, cfg.compress_program.as_deref(), locale, program_name, sys)?;
            }
            let src = MergeSource::Temp {
                path: node.path.clone(),
                compressed: node.compressed,
            };
            temp_nodes.push(node);
            Ok(src)
        };

        let mut spilled: Vec<MergeSource> = Vec::new();
        for f in &files {
            let mut stream = match open_merge_source(&MergeSource::File(f.clone()), None, sys) {
                Ok(s) => s,
                Err((e, path, _)) => {
                    cleanup_temps(&temp_nodes, sys);
                    let mut m = Vec::from(&b"cannot read: "[..]);
                    m.extend_from_slice(&path);
                    emit_stderr(sys, &format_error(program_name, Some(e), &m));
                    return SORT_FAILURE;
                }
            };
            loop {
                let line_opt = match stream.next_line(delim, sys) {
                    Ok(v) => v,
                    Err(e) => {
                        stream.finish(sys).ok();
                        cleanup_temps(&temp_nodes, sys);
                        let mut m = Vec::from(&b"cannot read: "[..]);
                        m.extend_from_slice(f);
                        emit_stderr(sys, &format_error(program_name, Some(e), &m));
                        return SORT_FAILURE;
                    }
                };
                let Some(line) = line_opt else {
                    break;
                };
                chunk_bytes += line.len() + 32;
                chunk_lines.push(line);
                if chunk_bytes > limit && chunk_lines.len() >= 2 {
                    match flush_chunk_to_temp(
                        &mut chunk_lines,
                        &mut temp_nodes,
                        &mut temp_idx,
                        &mut last_comp_err,
                        &mut sigpipe_was_default,
                        sys,
                    ) {
                        Ok(src) => {
                            spilled.push(src);
                            chunk_bytes = 0;
                        }
                        Err(_) => {
                            stream.finish(sys).ok();
                            cleanup_temps(&temp_nodes, sys);
                            return SORT_FAILURE;
                        }
                    }
                }
            }
            stream.finish(sys).ok();
        }

        if spilled.is_empty() {
            chunk_lines.sort_by(|a, b| {
                compare_lines(a, b, &cfg.keys, &cfg.global, cfg.tab, disable_last_resort, &env)
            });
            let rc = emit_lines_output(
                &chunk_lines,
                delim,
                &cfg,
                disable_last_resort,
                &env,
                program_name,
                sys,
            );
            cleanup_temps(&temp_nodes, sys);
            return rc;
        }
        if !chunk_lines.is_empty() {
            match flush_chunk_to_temp(
                &mut chunk_lines,
                &mut temp_nodes,
                &mut temp_idx,
                &mut last_comp_err,
                &mut sigpipe_was_default,
                sys,
            ) {
                Ok(src) => spilled.push(src),
                Err(_) => {
                    cleanup_temps(&temp_nodes, sys);
                    return SORT_FAILURE;
                }
            }
        }
        spilled
    };

    // Multi-way merge loop supporting --batch-size, limited FDs, and -o output-is-input,
    // preserving run order across multi-pass merge rounds.
    let mut round_rem = merge_queue.len();
    loop {
        if round_rem == 0 {
            round_rem = merge_queue.len();
        }
        let out_overlap = cfg.output_file.as_deref().is_some_and(|op| {
            merge_queue.iter().any(|src| match src {
                MergeSource::File(p) => p != b"-" && same_output_file(p, op, sys),
                MergeSource::Temp { .. } => false,
            })
        });
        if round_rem == 1 && merge_queue.len() > 1 {
            let tail = merge_queue.remove(0);
            merge_queue.push(tail);
            round_rem = merge_queue.len();
            continue;
        }

        let batch_cap = cfg.nmerge.min(round_rem).max(1);
        let mut opened_streams: Vec<LineStream> = Vec::with_capacity(batch_cap);
        let mut consumed = 0usize;

        for src in merge_queue.iter().take(batch_cap) {
            match open_merge_source(src, cfg.compress_program.as_deref(), sys) {
                Ok(st) => {
                    opened_streams.push(st);
                    consumed += 1;
                }
                Err((EMFILE, _, _)) if opened_streams.len() >= 2 => {
                    while opened_streams.len() > 2 {
                        if let Some(extra) = opened_streams.pop() {
                            let freed = extra.close_on_drop;
                            extra.finish(sys).ok();
                            consumed -= 1;
                            if freed {
                                break;
                            }
                        }
                    }
                    break;
                }
                Err((e, path, comp_fail)) => {
                    for s in opened_streams {
                        s.finish(sys).ok();
                    }
                    cleanup_temps(&temp_nodes, sys);
                    if comp_fail {
                        let mut m = Vec::from(&b"could not run compress program "[..]);
                        m.extend_from_slice(&quote_shell_escape_always(&path, locale));
                        m.extend_from_slice(b" -d");
                        emit_stderr(sys, &format_error(program_name, Some(e), &m));
                    } else if cfg.merge_only {
                        let _ = emit_open_failed(program_name, &path, e, locale, sys);
                    } else {
                        let mut m = Vec::from(&b"cannot read: "[..]);
                        m.extend_from_slice(&path);
                        emit_stderr(sys, &format_error(program_name, Some(e), &m));
                    }
                    return SORT_FAILURE;
                }
            }
        }

        // Preserve at least 1 FD slot for output/temp file when opening batch under EMFILE
        let remaining = merge_queue.len() - consumed;
        let is_final = remaining == 0 && !out_overlap;

        if is_final {
            let out_fd_res = cfg
                .output_file
                .as_deref()
                .map(|op| sys.open_write_target(op, false));
            let fallthrough_emfile =
                matches!(out_fd_res, Some(Err(EMFILE))) && opened_streams.len() > 2;
            if !fallthrough_emfile {
                let out_fd = match out_fd_res {
                    Some(Ok(fd)) => fd,
                    Some(Err(e)) => {
                        let op = cfg.output_file.as_deref().unwrap_or(b"-");
                        for s in opened_streams {
                            s.finish(sys).ok();
                        }
                        cleanup_temps(&temp_nodes, sys);
                        return emit_open_failed(program_name, op, e, locale, sys);
                    }
                    None => 1,
                };

                let res = merge_streams_to_fd(
                    opened_streams,
                    out_fd,
                    true,
                    delim,
                    cfg.unique,
                    &cfg.keys,
                    &cfg.global,
                    cfg.tab,
                    disable_last_resort,
                    cfg.debug,
                    cfg.compress_program.as_deref(),
                    program_name,
                    &env,
                    sys,
                );
                if out_fd != 1 {
                    let _ = sys.close_fd(out_fd);
                }
                cleanup_temps(&temp_nodes, sys);
                if let Err((e, reported)) = res {
                    if e == 32 && sigpipe_was_default == Some(true) {
                        return 128 + 13;
                    }
                    if !reported {
                        emit_stderr(sys, &format_error(program_name, Some(e), b"write failed"));
                    }
                    return SORT_FAILURE;
                }
                return 0;
            }
        }

        let (node, wfd, child_pid, _) = loop {
            let emit_on_emfile = opened_streams.len() <= 2;
            match create_temp_node(
                &cfg.temp_dirs,
                &mut temp_idx,
                cfg.compress_program.as_deref(),
                &mut last_comp_err,
                &mut sigpipe_was_default,
                program_name,
                locale,
                emit_on_emfile,
                sys,
            ) {
                Ok(v) => break v,
                Err(EMFILE) if opened_streams.len() > 2 => {
                    while opened_streams.len() > 2 {
                        if let Some(extra) = opened_streams.pop() {
                            let freed = extra.close_on_drop;
                            extra.finish(sys).ok();
                            consumed -= 1;
                            if freed {
                                break;
                            }
                        }
                    }
                }
                Err(_) => {
                    for s in opened_streams {
                        s.finish(sys).ok();
                    }
                    cleanup_temps(&temp_nodes, sys);
                    return SORT_FAILURE;
                }
            }
        };

        let mres = merge_streams_to_fd(
            opened_streams,
            wfd,
            false,
            delim,
            false,
            &cfg.keys,
            &cfg.global,
            cfg.tab,
            disable_last_resort,
            false,
            cfg.compress_program.as_deref(),
            program_name,
            &env,
            sys,
        );
        let _ = sys.close_fd(wfd);
        let comp_reap = if let Some(pid) = child_pid {
            reap_compressor(pid, cfg.compress_program.as_deref(), locale, program_name, sys)
        } else {
            Ok(())
        };
        if let Err((e, reported)) = mres {
            cleanup_temps(&temp_nodes, sys);
            if !reported {
                emit_stderr(sys, &format_error(program_name, Some(e), b"write failed"));
            }
            return SORT_FAILURE;
        }
        if comp_reap.is_err() {
            cleanup_temps(&temp_nodes, sys);
            return SORT_FAILURE;
        }

        let used: Vec<MergeSource> = merge_queue.drain(..consumed).collect();
        for src in used {
            if let MergeSource::Temp { path, .. } = src {
                let _ = sys.unlink(&path);
            }
        }
        let next_src = MergeSource::Temp {
            path: node.path.clone(),
            compressed: node.compressed,
        };
        temp_nodes.push(node);
        merge_queue.push(next_src);
        round_rem = round_rem.saturating_sub(consumed);
    }
}

fn emit_lines_output(
    lines: &[Vec<u8>],
    delim: u8,
    cfg: &SortConfig,
    disable_last_resort: bool,
    env: &SortEnv,
    program_name: &[u8],
    sys: &mut dyn Sys,
) -> i32 {
    let out_fd_opt = match cfg.output_file {
        Some(ref out_path) => match sys.open_write_target(out_path, false) {
            Ok(fd) => Some((out_path.as_slice(), fd)),
            Err(errno) => return emit_open_failed(program_name, out_path, errno, env.locale, sys),
        },
        None => None,
    };

    let flush_chunk = |buf: &mut Vec<u8>, sys: &mut dyn Sys| -> Result<(), i32> {
        if buf.is_empty() {
            return Ok(());
        }
        if let Some((out_path, fd)) = out_fd_opt {
            if let Err(errno) = sys.write_fd(fd, buf) {
                emit_stderr(
                    sys,
                    &format_error(program_name, Some(errno), &quote_shell_escape(out_path, env.locale)),
                );
                return Err(SORT_FAILURE);
            }
        } else if let Err(code) = write_stdout_checked(sys, program_name, buf, SORT_FAILURE) {
            return Err(code);
        }
        buf.clear();
        Ok(())
    };

    let mut out = Vec::with_capacity(65536);
    let mut prev: Option<&[u8]> = None;
    for line in lines {
        if cfg.unique {
            if let Some(p) = prev {
                if compare_lines(p, line, &cfg.keys, &cfg.global, cfg.tab, true, env) == Ordering::Equal {
                    continue;
                }
            }
            prev = Some(line.as_slice());
        }
        if cfg.debug {
            format_debug_line(
                &mut out,
                line,
                &cfg.keys,
                &cfg.global,
                cfg.tab,
                disable_last_resort,
                env,
            );
        } else {
            out.extend_from_slice(line);
            out.push(delim);
        }
        if out.len() >= 65536 {
            if let Err(code) = flush_chunk(&mut out, sys) {
                if let Some((_, fd)) = out_fd_opt {
                    let _ = sys.close_fd(fd);
                }
                return code;
            }
        }
    }

    if let Err(code) = flush_chunk(&mut out, sys) {
        if let Some((_, fd)) = out_fd_opt {
            let _ = sys.close_fd(fd);
        }
        return code;
    }
    if let Some((out_path, fd)) = out_fd_opt {
        if let Err(errno) = sys.close_fd(fd) {
            emit_stderr(
                sys,
                &format_error(program_name, Some(errno), &quote_shell_escape(out_path, env.locale)),
            );
            return SORT_FAILURE;
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::run;
    use rustbox_sys::mock::MockSys;

    #[test]
    fn key_end_past_separator_matches_gnu_10f() {
        let mut sys = MockSys::default();
        sys.stdin = b":ab\n:ba\n".to_vec();
        let rc = run(b"sort", &[b"-t", b":", b"-k", b"1.3,1.3"], &mut sys);
        assert_eq!(rc, 0);
        assert_eq!(sys.stdout, b":ba\n:ab\n");
    }

    #[test]
    fn sort_multipass_merge_preserves_run_order_and_dash_output_path() {
        // F36: batch-size=2 across 3 equal-key files must preserve A, B, C order (`-s`) and keep A (`-u`)
        let mut sys = MockSys::default();
        sys.files.insert(b"r1".to_vec(), b"1 A\n".to_vec());
        sys.files.insert(b"r2".to_vec(), b"1 B\n".to_vec());
        sys.files.insert(b"r3".to_vec(), b"1 C\n".to_vec());
        assert_eq!(
            run(b"sort", &[b"-m", b"--batch-size=2", b"-s", b"-k1,1", b"r1", b"r2", b"r3"], &mut sys),
            0
        );
        assert_eq!(sys.stdout, b"1 A\n1 B\n1 C\n");

        sys.stdout.clear();
        assert_eq!(
            run(b"sort", &[b"-m", b"--batch-size=2", b"-u", b"-k1,1", b"r1", b"r2", b"r3"], &mut sys),
            0
        );
        assert_eq!(sys.stdout, b"1 A\n");

        // F41: `sort -o -` writes sorted bytes to literal `-` file with empty stdout
        let mut sys_o = MockSys::default();
        sys_o.stdin = b"b\na\n".to_vec();
        assert_eq!(run(b"sort", &[b"-o", b"-"], &mut sys_o), 0);
        assert!(sys_o.stdout.is_empty());
        assert_eq!(sys_o.files.get(b"-".as_slice()).unwrap(), b"a\nb\n");
    }
}
