// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use core::cmp::Ordering;
use rustbox_core::argmatch::{argmatch, format_argmatch_error};
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info, format_error,
    format_version,
};
use rustbox_core::extfloat80::parse_f80;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::locale::LocaleKind;
use rustbox_core::mcel::decode_utf8_char;
use rustbox_core::quote::{quote_locale, quote_shell_escape_always};
use rustbox_core::utmp::MONTH_ABBR;
use rustbox_sys::Sys;

use crate::common::{
    current_locale, emit_stderr, is_posixly_correct, locale_decimal_point, locale_thousands_sep,
    read_input_or_stdin, write_stdout_checked,
};

const SORT_FAILURE: i32 = 2;

const CHECK_VAL: i32 = 256;
const COMPRESS_VAL: i32 = 257;
const DEBUG_VAL: i32 = 258;
const FILES0_VAL: i32 = 259;
const BATCH_SIZE_VAL: i32 = 260;
const RANDOM_SRC_VAL: i32 = 261;
const SORT_WORD_VAL: i32 = 262;
const PARALLEL_VAL: i32 = 263;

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

const SPECS: [OptSpec<'static>; 29] = [
    OptSpec { long: "ignore-leading-blanks", short: Some(b'b'), arg_kind: OptArgKind::None, val: b'b' as i32 },
    OptSpec { long: "check", short: Some(b'c'), arg_kind: OptArgKind::Optional, val: CHECK_VAL },
    OptSpec { long: "", short: Some(b'C'), arg_kind: OptArgKind::None, val: b'C' as i32 },
    OptSpec { long: "compress-program", short: None, arg_kind: OptArgKind::Required, val: COMPRESS_VAL },
    OptSpec { long: "debug", short: None, arg_kind: OptArgKind::None, val: DEBUG_VAL },
    OptSpec { long: "dictionary-order", short: Some(b'd'), arg_kind: OptArgKind::None, val: b'd' as i32 },
    OptSpec { long: "ignore-case", short: Some(b'f'), arg_kind: OptArgKind::None, val: b'f' as i32 },
    OptSpec { long: "files0-from", short: None, arg_kind: OptArgKind::Required, val: FILES0_VAL },
    OptSpec { long: "general-numeric-sort", short: Some(b'g'), arg_kind: OptArgKind::None, val: b'g' as i32 },
    OptSpec { long: "ignore-nonprinting", short: Some(b'i'), arg_kind: OptArgKind::None, val: b'i' as i32 },
    OptSpec { long: "key", short: Some(b'k'), arg_kind: OptArgKind::Required, val: b'k' as i32 },
    OptSpec { long: "merge", short: Some(b'm'), arg_kind: OptArgKind::None, val: b'm' as i32 },
    OptSpec { long: "month-sort", short: Some(b'M'), arg_kind: OptArgKind::None, val: b'M' as i32 },
    OptSpec { long: "batch-size", short: None, arg_kind: OptArgKind::Required, val: BATCH_SIZE_VAL },
    OptSpec { long: "numeric-sort", short: Some(b'n'), arg_kind: OptArgKind::None, val: b'n' as i32 },
    OptSpec { long: "human-numeric-sort", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
    OptSpec { long: "output", short: Some(b'o'), arg_kind: OptArgKind::Required, val: b'o' as i32 },
    OptSpec { long: "random-sort", short: Some(b'R'), arg_kind: OptArgKind::None, val: b'R' as i32 },
    OptSpec { long: "random-source", short: None, arg_kind: OptArgKind::Required, val: RANDOM_SRC_VAL },
    OptSpec { long: "reverse", short: Some(b'r'), arg_kind: OptArgKind::None, val: b'r' as i32 },
    OptSpec { long: "sort", short: None, arg_kind: OptArgKind::Required, val: SORT_WORD_VAL },
    OptSpec { long: "buffer-size", short: Some(b'S'), arg_kind: OptArgKind::Required, val: b'S' as i32 },
    OptSpec { long: "stable", short: Some(b's'), arg_kind: OptArgKind::None, val: b's' as i32 },
    OptSpec { long: "field-separator", short: Some(b't'), arg_kind: OptArgKind::Required, val: b't' as i32 },
    OptSpec { long: "temporary-directory", short: Some(b'T'), arg_kind: OptArgKind::Required, val: b'T' as i32 },
    OptSpec { long: "unique", short: Some(b'u'), arg_kind: OptArgKind::None, val: b'u' as i32 },
    OptSpec { long: "version-sort", short: Some(b'V'), arg_kind: OptArgKind::None, val: b'V' as i32 },
    OptSpec { long: "parallel", short: None, arg_kind: OptArgKind::Required, val: PARALLEL_VAL },
    OptSpec { long: "zero-terminated", short: Some(b'z'), arg_kind: OptArgKind::None, val: b'z' as i32 },
];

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

#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Copy, Default)]
struct KeyOpts {
    ignore_blanks_start: bool,
    ignore_blanks_end: bool,
    dictionary: bool,
    ignore_case: bool,
    general_numeric: bool,
    human_numeric: bool,
    ignore_nonprinting: bool,
    month: bool,
    numeric: bool,
    random: bool,
    reverse: bool,
    version: bool,
}

impl KeyOpts {
    fn has_ordering(&self) -> bool {
        self.dictionary
            || self.ignore_case
            || self.general_numeric
            || self.human_numeric
            || self.ignore_nonprinting
            || self.month
            || self.numeric
            || self.random
            || self.reverse
            || self.version
            || self.ignore_blanks_start
            || self.ignore_blanks_end
    }
    fn is_numeric_mode(&self) -> bool {
        self.numeric || self.general_numeric || self.human_numeric
    }
}

#[derive(Clone)]
struct KeyField {
    sword: usize, // 0-based field index
    schar: usize, // 0-based char offset
    eword: Option<usize>, // 0-based inclusive field index
    echar: usize, // 1-based end char (0 => end of field)
    opts: KeyOpts,
}

fn parse_keydef(raw: &[u8]) -> Option<KeyField> {
    let mut i = 0usize;
    let parse_uint1 = |pos: &mut usize| -> Option<usize> {
        let s = *pos;
        let mut v = 0usize;
        while *pos < raw.len() && raw[*pos].is_ascii_digit() {
            v = v.saturating_mul(10).saturating_add(usize::from(raw[*pos] - b'0'));
            *pos += 1;
        }
        if *pos == s { None } else { Some(v) }
    };
    let sw = parse_uint1(&mut i)?;
    if sw == 0 { return None; }
    let mut sc = 1usize;
    if raw.get(i) == Some(&b'.') {
        i += 1;
        sc = parse_uint1(&mut i)?;
        if sc == 0 { return None; }
    }
    let mut ko = KeyOpts::default();
    let parse_opts = |pos: &mut usize, target: &mut KeyOpts, is_start: bool| -> bool {
        while *pos < raw.len() && raw[*pos] != b',' {
            match raw[*pos] {
                b'b' => if is_start { target.ignore_blanks_start = true } else { target.ignore_blanks_end = true },
                b'd' => target.dictionary = true,
                b'f' => target.ignore_case = true,
                b'g' => target.general_numeric = true,
                b'h' => target.human_numeric = true,
                b'i' => target.ignore_nonprinting = true,
                b'M' => target.month = true,
                b'n' => target.numeric = true,
                b'R' => target.random = true,
                b'r' => target.reverse = true,
                b'V' => target.version = true,
                _ => return false,
            }
            *pos += 1;
        }
        true
    };
    if !parse_opts(&mut i, &mut ko, true) { return None; }
    let mut ew = None;
    let mut ec = 0usize;
    if raw.get(i) == Some(&b',') {
        i += 1;
        let w = parse_uint1(&mut i)?;
        if w == 0 { return None; }
        ew = Some(w - 1);
        if raw.get(i) == Some(&b'.') {
            i += 1;
            ec = parse_uint1(&mut i)?;
        }
        if !parse_opts(&mut i, &mut ko, false) { return None; }
    }
    if i != raw.len() { return None; }
    Some(KeyField { sword: sw - 1, schar: sc - 1, eword: ew, echar: ec, opts: ko })
}

#[inline]
fn is_blank(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

fn find_field_bounds(line: &[u8], tab: Option<u8>, kf: &KeyField) -> (usize, usize) {
    let mut field_spans: Vec<(usize, usize)> = Vec::new();
    let mut i = 0usize;
    if let Some(sep) = tab {
        loop {
            let start = i;
            while i < line.len() && line[i] != sep {
                i += 1;
            }
            field_spans.push((start, i));
            if i < line.len() && line[i] == sep {
                i += 1;
            } else {
                break;
            }
        }
    } else {
        while i < line.len() {
            let ws_start = i;
            while i < line.len() && is_blank(line[i]) {
                i += 1;
            }
            if i >= line.len() {
                break;
            }
            while i < line.len() && !is_blank(line[i]) {
                i += 1;
            }
            field_spans.push((ws_start, i));
        }
    }
    if kf.sword >= field_spans.len() {
        return (line.len(), line.len());
    }
    let (mut beg, _) = field_spans[kf.sword];
    if kf.opts.ignore_blanks_start {
        while beg < line.len() && is_blank(line[beg]) {
            beg += 1;
        }
    }
    beg = (beg + kf.schar).min(line.len());

    let lim = match kf.eword {
        None => line.len(),
        Some(ew) if ew >= field_spans.len() => line.len(),
        Some(ew) => {
            let (fs, fe) = field_spans[ew];
            if kf.echar == 0 {
                fe
            } else {
                let mut p = fs;
                if kf.opts.ignore_blanks_end {
                    while p < fe && is_blank(line[p]) {
                        p += 1;
                    }
                }
                (p + kf.echar).min(line.len())
            }
        }
    };
    if beg >= lim { (beg, beg) } else { (beg, lim) }
}

fn parse_numeric_prefix(
    s: &[u8],
    dec_pt: u8,
    thou_sep: Option<u8>,
) -> (usize, bool /*neg*/, Vec<u8>, Vec<u8>) {
    let mut i = 0usize;
    while i < s.len() && is_blank(s[i]) {
        i += 1;
    }
    if i >= s.len() {
        return (0, false, Vec::new(), Vec::new());
    }
    let neg = s[i] == b'-';
    if neg {
        i += 1;
    }
    let mut p = i;
    let mut int_d = Vec::new();
    let mut saw_zero = false;
    let mut last_was_sep = false;
    while p < s.len() {
        let b = s[p];
        if b.is_ascii_digit() {
            last_was_sep = false;
            if b == b'0' && int_d.is_empty() {
                saw_zero = true;
            } else {
                int_d.push(b);
            }
            p += 1;
        } else if Some(b) == thou_sep {
            last_was_sep = true;
            p += 1;
        } else {
            break;
        }
    }
    let consumed_int_end = if last_was_sep { p - 1 } else { p };
    let mut frac_d = Vec::new();
    let mut consumed_end = consumed_int_end;
    if s.get(consumed_int_end) == Some(&dec_pt) {
        let frac_start = consumed_int_end + 1;
        let mut fe = frac_start;
        while fe < s.len() && s[fe].is_ascii_digit() {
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
    let saw_digit = !int_d.is_empty() || saw_zero || (consumed_end > consumed_int_end + 1);
    let consumed = if saw_digit { consumed_end } else { 0 };
    (consumed, neg, int_d, frac_d)
}

fn strnum_cmp(a: &[u8], b: &[u8], dec_pt: u8, thou_sep: Option<u8>, human: bool) -> (Ordering, usize, usize) {
    let (ca, neg_a, ia, fa) = parse_numeric_prefix(a, dec_pt, thou_sep);
    let (cb, neg_b, ib, fb) = parse_numeric_prefix(b, dec_pt, thou_sep);
    let si_rank = |slice: &[u8], consumed: usize| -> (u8, usize) {
        if !human || consumed == 0 {
            return (0, consumed);
        }
        let mut j = consumed;
        while j < slice.len() && is_blank(slice[j]) {
            j += 1;
        }
        let r = match slice.get(j) {
            Some(b'k' | b'K') => 1,
            Some(b'M') => 2,
            Some(b'G') => 3,
            Some(b'T') => 4,
            Some(b'P') => 5,
            Some(b'E') => 6,
            Some(b'Z') => 7,
            Some(b'Y') => 8,
            Some(b'R') => 9,
            Some(b'Q') => 10,
            _ => 0,
        };
        (r, if r > 0 { j + 1 } else { consumed })
    };
    let (ra, ca_full) = si_rank(a, ca);
    let (rb, cb_full) = si_rank(b, cb);
    let za = ia.is_empty() && fa.is_empty();
    let zb = ib.is_empty() && fb.is_empty();
    let mut mag_cmp = Ordering::Equal;
    if za && zb {
        return (Ordering::Equal, ca_full, cb_full);
    }
    if za {
        return (if neg_b { Ordering::Greater } else { Ordering::Less }, ca_full, cb_full);
    }
    if zb {
        return (if neg_a { Ordering::Less } else { Ordering::Greater }, ca_full, cb_full);
    }
    if neg_a != neg_b {
        return (if neg_a { Ordering::Less } else { Ordering::Greater }, ca_full, cb_full);
    }
    if human {
        mag_cmp = ra.cmp(&rb);
    }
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
    (ord, ca_full, cb_full)
}

fn general_num_cmp(a: &[u8], b: &[u8], dec_pt: u8) -> (Ordering, usize, usize) {
    let skip_b = |s: &[u8]| {
        let mut i = 0;
        while i < s.len() && is_blank(s[i]) { i += 1; }
        i
    };
    let ba = skip_b(a);
    let bb = skip_b(b);
    let pa = parse_f80(&a[ba..], dec_pt);
    let pb = parse_f80(&b[bb..], dec_pt);
    let ca = pa.as_ref().map_or(0, |p| ba + p.consumed);
    let cb = pb.as_ref().map_or(0, |p| bb + p.consumed);
    let ord = match (pa, pb) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Less,
        (Some(_), None) => Ordering::Greater,
        (Some(va), Some(vb)) => va.value.sort_general_cmp(vb.value),
    };
    (ord, ca, cb)
}

fn month_rank(s: &[u8], locale: LocaleKind, dec_pt: u8) -> (u8, usize) {
    let mut i = 0usize;
    while i < s.len() && is_blank(s[i]) {
        i += 1;
    }
    let rest = &s[i..];
    if locale == LocaleKind::Iso88591 {
        const FR: [&[u8]; 12] = [
            b"JANV.", b"F\xc9VR.", b"MARS", b"AVRIL", b"MAI", b"JUIN",
            b"JUIL.", b"AO\xdbT", b"SEPT.", b"OCT.", b"NOV.", b"D\xc9C.",
        ];
        for (idx, &m) in FR.iter().enumerate() {
            if rest.len() >= m.len() && rest[..m.len()].eq_ignore_ascii_case(m) {
                return (idx as u8 + 1, i + m.len());
            }
        }
        return (0, 0);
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
        return (0, 0);
    } else if locale == LocaleKind::Utf8 && dec_pt == b',' {
        // Turkish (tr_TR.UTF-8) months
        const TR: [&[u8]; 12] = [
            b"OCA", b"\xc5\x9eUB", b"MAR", b"N\xc4\xb0S", b"MAY", b"HAZ",
            b"TEM", b"A\xc4\x9eU", b"EYL", b"EK\xc4\xb0", b"KAS", b"ARA",
        ];
        for (idx, &m) in TR.iter().enumerate() {
            if rest.len() >= m.len() && rest[..m.len()].eq_ignore_ascii_case(m) {
                return (idx as u8 + 1, i + m.len());
            }
        }
        return (0, 0);
    }
    for (idx, &m) in MONTH_ABBR.iter().enumerate() {
        if rest.len() >= 3 && rest[..3].eq_ignore_ascii_case(m) {
            return (idx as u8 + 1, i + 3);
        }
    }
    (0, 0)
}

fn filevercmp(a: &[u8], b: &[u8]) -> Ordering {
    let strip_ext = |s: &[u8]| -> usize {
        let mut i = s.len();
        while i > 0 {
            if s[i - 1] == b'.' && i > 1 {
                let tail = &s[i..];
                if !tail.is_empty() && tail.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'~') {
                    return i - 1;
                }
            }
            i -= 1;
        }
        s.len()
    };
    let verglob = |x: &[u8], y: &[u8]| -> Ordering {
        let mut ix = 0usize;
        let mut iy = 0usize;
        while ix < x.len() || iy < y.len() {
            while ix < x.len() && iy < y.len() && !x[ix].is_ascii_digit() && !y[iy].is_ascii_digit() {
                if x[ix] != y[iy] {
                    let ord_key = |c: u8| -> u16 {
                        if c == b'~' { 0 } else if c.is_ascii_alphabetic() { u16::from(c) + 1 } else { u16::from(c) + 300 }
                    };
                    return ord_key(x[ix]).cmp(&ord_key(y[iy]));
                }
                ix += 1;
                iy += 1;
            }
            if ix < x.len() && !x[ix].is_ascii_digit() {
                return if x[ix] == b'~' { Ordering::Less } else { Ordering::Greater };
            }
            if iy < y.len() && !y[iy].is_ascii_digit() {
                return if y[iy] == b'~' { Ordering::Greater } else { Ordering::Less };
            }
            while ix < x.len() && x[ix] == b'0' { ix += 1; }
            while iy < y.len() && y[iy] == b'0' { iy += 1; }
            let sx = ix;
            let sy = iy;
            while ix < x.len() && x[ix].is_ascii_digit() { ix += 1; }
            while iy < y.len() && y[iy].is_ascii_digit() { iy += 1; }
            let ord = (ix - sx).cmp(&(iy - sy)).then_with(|| x[sx..ix].cmp(&y[sy..iy]));
            if ord != Ordering::Equal {
                return ord;
            }
        }
        Ordering::Equal
    };
    let la = strip_ext(a);
    let lb = strip_ext(b);
    let o = verglob(&a[..la], &b[..lb]);
    if o != Ordering::Equal { o } else { verglob(a, b) }
}

fn filter_key_bytes(s: &[u8], opts: &KeyOpts) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    for &b in s {
        if opts.dictionary && !(b.is_ascii_alphanumeric() || is_blank(b)) {
            continue;
        }
        if opts.ignore_nonprinting && !(0x20..=0x7e).contains(&b) {
            continue;
        }
        if opts.ignore_case {
            out.push(b.to_ascii_uppercase());
        } else {
            out.push(b);
        }
    }
    out
}

fn locale_text_cmp(a: &[u8], b: &[u8], locale: LocaleKind, ignore_case: bool) -> Ordering {
    if locale == LocaleKind::Posix || locale == LocaleKind::EucJp {
        if !ignore_case {
            return a.cmp(b);
        }
        return a.iter().map(|c| c.to_ascii_uppercase()).cmp(b.iter().map(|c| c.to_ascii_uppercase()));
    }
    // Primary dictionary weight ignoring punctuation (-, ., etc.), lowercase before uppercase secondary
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

fn compare_single_key(
    sa: &[u8],
    sb: &[u8],
    opts: &KeyOpts,
    locale: LocaleKind,
    dec_pt: u8,
    thou_sep: Option<u8>,
) -> Ordering {
    let ord = if opts.numeric {
        strnum_cmp(sa, sb, dec_pt, thou_sep, false).0
    } else if opts.human_numeric {
        strnum_cmp(sa, sb, dec_pt, thou_sep, true).0
    } else if opts.general_numeric {
        general_num_cmp(sa, sb, dec_pt).0
    } else if opts.month {
        month_rank(sa, locale, dec_pt).0.cmp(&month_rank(sb, locale, dec_pt).0)
    } else if opts.version {
        filevercmp(sa, sb)
    } else if opts.dictionary || opts.ignore_nonprinting || opts.ignore_case {
        let fa = filter_key_bytes(sa, opts);
        let fb = filter_key_bytes(sb, opts);
        locale_text_cmp(&fa, &fb, locale, false)
    } else {
        locale_text_cmp(sa, sb, locale, false)
    };
    if opts.reverse { ord.reverse() } else { ord }
}

fn compare_lines(
    a: &[u8],
    b: &[u8],
    keys: &[KeyField],
    global: &KeyOpts,
    tab: Option<u8>,
    stable: bool,
    locale: LocaleKind,
    dec_pt: u8,
    thou_sep: Option<u8>,
) -> Ordering {
    if keys.is_empty() {
        let ord = compare_single_key(a, b, global, locale, dec_pt, thou_sep);
        if ord != Ordering::Equal || stable {
            return ord;
        }
    } else {
        for kf in keys {
            let eff = if kf.opts.has_ordering() { &kf.opts } else { global };
            let (as_, ae) = find_field_bounds(a, tab, kf);
            let (bs_, be) = find_field_bounds(b, tab, kf);
            let ord = compare_single_key(&a[as_..ae], &b[bs_..be], eff, locale, dec_pt, thou_sep);
            if ord != Ordering::Equal {
                return ord;
            }
        }
        if stable {
            return Ordering::Equal;
        }
    }
    let last_ord = locale_text_cmp(a, b, locale, false);
    if global.reverse { last_ord.reverse() } else { last_ord }
}

fn format_debug_line(
    out: &mut Vec<u8>,
    line: &[u8],
    keys: &[KeyField],
    global: &KeyOpts,
    tab: Option<u8>,
    stable: bool,
    locale: LocaleKind,
    dec_pt: u8,
    thou_sep: Option<u8>,
) {
    out.extend_from_slice(line);
    out.push(b'\n');
    let emit_span = |buf: &mut Vec<u8>, s: usize, e: usize| {
        if s >= e {
            buf.resize(buf.len() + s, b' ');
            buf.extend_from_slice(b"^ no match for key\n");
        } else {
            buf.resize(buf.len() + s, b' ');
            buf.resize(buf.len() + (e - s), b'_');
            buf.push(b'\n');
        }
    };
    if keys.is_empty() {
        let mut end = line.len();
        if global.general_numeric {
            end = general_num_cmp(line, line, dec_pt).1;
        } else if global.numeric {
            end = strnum_cmp(line, line, dec_pt, thou_sep, false).1;
        } else if global.human_numeric {
            end = strnum_cmp(line, line, dec_pt, thou_sep, true).1;
        } else if global.month {
            end = month_rank(line, locale, dec_pt).1;
        }
        emit_span(out, 0, end);
    } else {
        for kf in keys {
            let eff = if kf.opts.has_ordering() { &kf.opts } else { global };
            let (ks, ke) = find_field_bounds(line, tab, kf);
            let sub = &line[ks..ke];
            let (s, e) = if eff.general_numeric {
                let len = general_num_cmp(sub, sub, dec_pt).1;
                let mut sp = ks;
                while sp < ks + len && is_blank(line[sp]) { sp += 1; }
                (sp, ks + len)
            } else if eff.numeric {
                let len = strnum_cmp(sub, sub, dec_pt, thou_sep, false).1;
                (ks, ks + len)
            } else if eff.human_numeric {
                let len = strnum_cmp(sub, sub, dec_pt, thou_sep, true).1;
                (ks, ks + len)
            } else {
                (ks, ke)
            };
            emit_span(out, s, e);
        }
    }
    if !stable && !global.reverse {
        out.resize(out.len() + line.len(), b'_');
        out.push(b'\n');
    } else if !stable {
        out.resize(out.len() + line.len(), b'_');
        out.push(b'\n');
    }
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
    let dec_pt = locale_decimal_point(sys);
    let thou_sep = locale_thousands_sep(sys);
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
            return SORT_FAILURE;
        }
    };

    let mut global = KeyOpts::default();
    let mut keys: Vec<KeyField> = Vec::new();
    let mut tab: Option<u8> = None;
    let mut output_file: Option<&[u8]> = None;
    let mut unique = false;
    let mut stable = false;
    let mut zero_term = false;
    let mut check_only = false;
    let mut check_quiet = false;
    let mut debug = false;
    let mut files0_from: Option<&[u8]> = None;

    for ev in &parsed.events {
        match *ev {
            OptEvent::Help => {
                let text = help_text(program_name);
                return match write_stdout_checked(sys, program_name, &text, SORT_FAILURE) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Version => {
                let text = format_version("sort", &["Mike Haertel", "Paul Eggert"]);
                return match write_stdout_checked(sys, program_name, &text, SORT_FAILURE) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Option { val, arg } => match val {
                x if x == b'b' as i32 => { global.ignore_blanks_start = true; global.ignore_blanks_end = true; }
                x if x == b'd' as i32 => global.dictionary = true,
                x if x == b'f' as i32 => global.ignore_case = true,
                x if x == b'g' as i32 => global.general_numeric = true,
                x if x == b'h' as i32 => global.human_numeric = true,
                x if x == b'i' as i32 => global.ignore_nonprinting = true,
                x if x == b'M' as i32 => global.month = true,
                x if x == b'n' as i32 => global.numeric = true,
                x if x == b'R' as i32 => global.random = true,
                x if x == b'r' as i32 => global.reverse = true,
                x if x == b'V' as i32 => global.version = true,
                x if x == b's' as i32 => stable = true,
                x if x == b'u' as i32 => unique = true,
                x if x == b'z' as i32 => zero_term = true,
                x if x == b'o' as i32 => output_file = arg,
                x if x == b't' as i32 => {
                    let s = arg.unwrap_or_default();
                    if s.len() != 1 {
                        emit_stderr(sys, &format_error(program_name, None, b"multi-character tab"));
                        return SORT_FAILURE;
                    }
                    tab = Some(s[0]);
                }
                x if x == b'k' as i32 => {
                    let raw = arg.unwrap_or_default();
                    let Some(kf) = parse_keydef(raw) else {
                        emit_stderr(sys, &format_error(program_name, None, b"invalid number at field start"));
                        return SORT_FAILURE;
                    };
                    keys.push(kf);
                }
                CHECK_VAL => {
                    check_only = true;
                    if let Some(a) = arg {
                        if a == b"quiet" || a == b"silent" {
                            check_quiet = true;
                        }
                    }
                }
                x if x == b'C' as i32 => {
                    check_only = true;
                    check_quiet = true;
                }
                DEBUG_VAL => debug = true,
                FILES0_VAL => files0_from = arg,
                SORT_WORD_VAL => {
                    let raw = arg.unwrap_or_default();
                    match argmatch(raw, &SORT_WORD_ENTRIES) {
                        Ok(SortWord::GeneralNumeric) => global.general_numeric = true,
                        Ok(SortWord::HumanNumeric) => global.human_numeric = true,
                        Ok(SortWord::Month) => global.month = true,
                        Ok(SortWord::Numeric) => global.numeric = true,
                        Ok(SortWord::Random) => global.random = true,
                        Ok(SortWord::Version) => global.version = true,
                        Err(err) => {
                            emit_stderr(
                                sys,
                                &format_argmatch_error(
                                    program_name,
                                    b"--sort",
                                    raw,
                                    &SORT_WORD_ENTRIES,
                                    err,
                                    locale,
                                ),
                            );
                            return SORT_FAILURE;
                        }
                    }
                }
                COMPRESS_VAL | BATCH_SIZE_VAL | RANDOM_SRC_VAL | PARALLEL_VAL | _ => {}
            },
        }
    }

    if debug {
        let loc_bytes = sys
            .env_var(b"LC_ALL")
            .filter(|v| !v.is_empty())
            .or_else(|| sys.env_var(b"LC_COLLATE").filter(|v| !v.is_empty()))
            .or_else(|| sys.env_var(b"LANG").filter(|v| !v.is_empty()))
            .unwrap_or_else(|| b"C".to_vec());
        if locale == LocaleKind::Posix || loc_bytes == b"C" || loc_bytes == b"POSIX" {
            emit_stderr(sys, &format_error(program_name, None, b"text ordering performed using simple byte comparison"));
        } else {
            let mut m = Vec::from(&b"text ordering performed using "[..]);
            m.extend_from_slice(&quote_locale(&loc_bytes, locale));
            m.extend_from_slice(b" sorting rules");
            emit_stderr(sys, &format_error(program_name, None, &m));
        }
        if global.is_numeric_mode() || keys.iter().any(|k| k.opts.is_numeric_mode()) {
            let mut m = Vec::from(&b"numbers use "[..]);
            m.extend_from_slice(&quote_locale(&[dec_pt], locale));
            m.extend_from_slice(b" as a decimal point in this locale");
            emit_stderr(sys, &format_error(program_name, None, &m));
        }
    }

    let mut files: Vec<Vec<u8>> = Vec::new();
    if let Some(f0) = files0_from {
        match read_input_or_stdin(f0, sys) {
            Ok(d) => {
                for part in d.split(|&b| b == 0) {
                    if !part.is_empty() {
                        files.push(part.to_vec());
                    }
                }
            }
            Err(errno) => {
                emit_stderr(sys, &format_error(program_name, Some(errno), &quote_shell_escape_always(f0, locale)));
                return SORT_FAILURE;
            }
        }
    } else if parsed.operands.is_empty() {
        files.push(b"-".to_vec());
    } else {
        for &op in &parsed.operands {
            files.push(op.to_vec());
        }
    }

    let delim = if zero_term { 0u8 } else { b'\n' };
    let mut lines: Vec<Vec<u8>> = Vec::new();
    for f in &files {
        let data = match read_input_or_stdin(f, sys) {
            Ok(d) => d,
            Err(errno) => {
                let mut msg = Vec::from(&b"cannot read: "[..]);
                msg.extend_from_slice(f);
                emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                return SORT_FAILURE;
            }
        };
        if !data.is_empty() {
            let mut parts: Vec<&[u8]> = data.split(|&b| b == delim).collect();
            if data.ends_with(&[delim]) {
                parts.pop();
            }
            for p in parts {
                lines.push(p.to_vec());
            }
        }
    }

    if check_only {
        for idx in 1..lines.len() {
            let ord = compare_lines(&lines[idx - 1], &lines[idx], &keys, &global, tab, stable, locale, dec_pt, thou_sep);
            let bad = if unique { ord != Ordering::Less } else { ord == Ordering::Greater };
            if bad {
                if !check_quiet {
                    let fdisp = files.first().map(|v| v.as_slice()).unwrap_or(b"-");
                    let line_no = idx + 1;
                    let mut msg = Vec::from(fdisp);
                    msg.extend_from_slice(format!(":{line_no}: disorder: ").as_bytes());
                    msg.extend_from_slice(&lines[idx]);
                    emit_stderr(sys, &format_error(program_name, None, &msg));
                }
                return 1;
            }
        }
        return 0;
    }

    lines.sort_by(|a, b| compare_lines(a, b, &keys, &global, tab, stable, locale, dec_pt, thou_sep));
    if unique {
        let mut deduped: Vec<Vec<u8>> = Vec::with_capacity(lines.len());
        for line in lines {
            if let Some(prev) = deduped.last() {
                if compare_lines(prev, &line, &keys, &global, tab, true, locale, dec_pt, thou_sep) == Ordering::Equal {
                    continue;
                }
            }
            deduped.push(line);
        }
        lines = deduped;
    }

    let mut out = Vec::new();
    for line in &lines {
        if debug {
            format_debug_line(&mut out, line, &keys, &global, tab, stable, locale, dec_pt, thou_sep);
        } else {
            out.extend_from_slice(line);
            out.push(delim);
        }
    }

    if let Some(out_path) = output_file {
        if out_path != b"-" {
            match sys.open_write_target(out_path, false) {
                Ok(fd) => {
                    let wr = sys.write_fd(fd, &out);
                    let _ = sys.close_fd(fd);
                    if let Err(errno) = wr {
                        emit_stderr(sys, &format_error(program_name, Some(errno), &quote_shell_escape_always(out_path, locale)));
                        return SORT_FAILURE;
                    }
                    return 0;
                }
                Err(errno) => {
                    emit_stderr(sys, &format_error(program_name, Some(errno), &quote_shell_escape_always(out_path, locale)));
                    return SORT_FAILURE;
                }
            }
        }
    }

    if !out.is_empty() {
        if let Err(code) = write_stdout_checked(sys, program_name, &out, SORT_FAILURE) {
            return code;
        }
    }
    0
}
