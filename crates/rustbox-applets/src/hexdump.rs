// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::diag::{format_error, short_program_name};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{format_ul_version, parse_ul_size_or_err};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const SPECS: [OptSpec<'static>; 15] = [
    OptSpec { long: "one-byte-octal", short: Some(b'b'), arg_kind: OptArgKind::None, val: b'b' as i32 },
    OptSpec { long: "one-byte-hex", short: Some(b'X'), arg_kind: OptArgKind::None, val: b'X' as i32 },
    OptSpec { long: "one-byte-char", short: Some(b'c'), arg_kind: OptArgKind::None, val: b'c' as i32 },
    OptSpec { long: "canonical", short: Some(b'C'), arg_kind: OptArgKind::None, val: b'C' as i32 },
    OptSpec { long: "two-bytes-decimal", short: Some(b'd'), arg_kind: OptArgKind::None, val: b'd' as i32 },
    OptSpec { long: "two-bytes-octal", short: Some(b'o'), arg_kind: OptArgKind::None, val: b'o' as i32 },
    OptSpec { long: "two-bytes-hex", short: Some(b'x'), arg_kind: OptArgKind::None, val: b'x' as i32 },
    OptSpec { long: "color", short: Some(b'L'), arg_kind: OptArgKind::Optional, val: b'L' as i32 },
    OptSpec { long: "format", short: Some(b'e'), arg_kind: OptArgKind::Required, val: b'e' as i32 },
    OptSpec { long: "format-file", short: Some(b'f'), arg_kind: OptArgKind::Required, val: b'f' as i32 },
    OptSpec { long: "length", short: Some(b'n'), arg_kind: OptArgKind::Required, val: b'n' as i32 },
    OptSpec { long: "skip", short: Some(b's'), arg_kind: OptArgKind::Required, val: b's' as i32 },
    OptSpec { long: "no-squeezing", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'v' as i32 },
    OptSpec { long: "", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
    OptSpec { long: "", short: Some(b'V'), arg_kind: OptArgKind::None, val: b'V' as i32 },
];

fn emit_out(sys: &mut dyn Sys, prog: &[u8], data: &[u8]) -> i32 {
    match write_stdout_checked(sys, prog, data, 1) {
        Ok(()) => 0,
        Err(rc) => rc,
    }
}

fn format_help(prog: &[u8]) -> Vec<u8> {
    let p = String::from_utf8_lossy(prog);
    format!(
        "\nUsage:\n {p} [options] <file>...\n\nDisplay file contents in hexadecimal, decimal, octal, or ascii.\n\nOptions:\n -b, --one-byte-octal      one-byte octal display\n -X, --one-byte-hex        one-byte hexadecimal display\n -c, --one-byte-char       one-byte character display\n -C, --canonical           canonical hex+ASCII display\n -d, --two-bytes-decimal   two-byte decimal display\n -o, --two-bytes-octal     two-byte octal display\n -x, --two-bytes-hex       two-byte hexadecimal display\n -L, --color[=<mode>]      interpret color formatting specifiers\n                             colors are enabled by default\n -e, --format <format>     format string to be used for displaying data\n -f, --format-file <file>  file that contains format strings\n -n, --length <length>     interpret only length bytes of input\n -s, --skip <offset>       skip offset bytes from the beginning\n -v, --no-squeezing        output identical lines\n\n -h, --help                display this help\n -V, --version             display version\n\nArguments:\n Values for <length> and <offset> may be followed by a suffix: KiB, MiB,\n GiB, TiB, PiB, EiB, ZiB, or YiB (where the \"iB\" is optional).\n\nFor more details see hexdump(1).\n"
    )
    .into_bytes()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PrFlags {
    Address(u8),
    EAddress(u8),
    Char,
    PChar,
    UChar,
    CChar,
    Int(u8),
    UInt(u8),
    Float,
    Str,
    Text,
}

#[derive(Clone)]
struct ColorCond {
    invert: bool,
    seq: &'static [u8],
    str_val: Option<Vec<u8>>,
    val: Option<i64>,
    offt: Option<u64>,
    range: usize,
}

#[derive(Clone)]
struct Pr {
    flags: PrFlags,
    bcnt: usize,
    zero_pad: bool,
    left_align: bool,
    alt_form: bool,
    plus_sign: bool,
    space_sign: bool,
    width: usize,
    prec: Option<usize>,
    prefix: Vec<u8>,
    suffix: Vec<u8>,
    nospace_trailing: usize,
    colorlist: Vec<ColorCond>,
}

struct Fu {
    reps: usize,
    setrep: bool,
    bcnt: usize,
    prs: Vec<Pr>,
}

struct Fs {
    fus: Vec<Fu>,
    bcnt: usize,
    endfu: bool,
}

fn unescape_quoted(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        if s[i] == b'\\' && i + 1 < s.len() {
            i += 1;
            match s[i] {
                b'a' => out.push(0x07),
                b'b' => out.push(0x08),
                b'f' => out.push(0x0c),
                b'n' => out.push(b'\n'),
                b'r' => out.push(b'\r'),
                b't' => out.push(b'\t'),
                b'v' => out.push(0x0b),
                b'0' => out.push(0),
                b'\\' => out.push(b'\\'),
                b'"' => out.push(b'"'),
                other => {
                    out.push(b'\\');
                    out.push(other);
                }
            }
        } else {
            out.push(s[i]);
        }
        i += 1;
    }
    out
}

fn color_seq_from_name(name: &[u8]) -> Option<&'static [u8]> {
    match name {
        b"black" => Some(b"\x1b[30m"),
        b"blink" => Some(b"\x1b[5m"),
        b"blue" => Some(b"\x1b[34m"),
        b"bold" => Some(b"\x1b[1m"),
        b"brown" => Some(b"\x1b[33m"),
        b"cyan" => Some(b"\x1b[36m"),
        b"darkgray" => Some(b"\x1b[1;30m"),
        b"gray" | b"lightgray" => Some(b"\x1b[37m"),
        b"green" => Some(b"\x1b[32m"),
        b"halfbright" => Some(b"\x1b[2m"),
        b"lightblue" => Some(b"\x1b[1;34m"),
        b"lightcyan" => Some(b"\x1b[1;36m"),
        b"lightgreen" => Some(b"\x1b[1;32m"),
        b"lightmagenta" => Some(b"\x1b[1;35m"),
        b"lightred" => Some(b"\x1b[1;31m"),
        b"magenta" => Some(b"\x1b[35m"),
        b"red" => Some(b"\x1b[31m"),
        b"reset" => Some(b"\x1b[0m"),
        b"reverse" => Some(b"\x1b[7m"),
        b"white" => Some(b"\x1b[1;37m"),
        b"yellow" => Some(b"\x1b[1;33m"),
        _ => None,
    }
}

fn parse_color_conds(prog: &[u8], raw: &[u8], bcnt: usize) -> Result<Vec<ColorCond>, Vec<u8>> {
    let mut conds = Vec::new();
    let mut rem = raw;
    while !rem.is_empty() {
        let invert = if rem.starts_with(b"!") {
            rem = &rem[1..];
            true
        } else {
            false
        };
        let cname_len = rem
            .iter()
            .position(|&b| matches!(b, b':' | b'@' | b','))
            .unwrap_or(rem.len());
        let cname = &rem[..cname_len];
        let Some(seq) = color_seq_from_name(cname) else {
            return Err(format!("{}: bad format\n", String::from_utf8_lossy(prog)).into_bytes());
        };
        rem = &rem[cname_len..];

        let mut str_val: Option<Vec<u8>> = None;
        let mut val: Option<i64> = None;
        if rem.starts_with(b":") {
            rem = &rem[1..];
            if rem.starts_with(b"0") {
                if rem.len() >= 2 && (rem[1] == b'x' || rem[1] == b'X') {
                    let hstart = 2usize;
                    let mut hend = hstart;
                    while hend < rem.len() && rem[hend].is_ascii_hexdigit() {
                        hend += 1;
                    }
                    if hend == hstart {
                        return Err(format!("{}: bad format\n", String::from_utf8_lossy(prog)).into_bytes());
                    }
                    let Ok(s) = core::str::from_utf8(&rem[hstart..hend]) else {
                        return Err(format!("{}: bad format\n", String::from_utf8_lossy(prog)).into_bytes());
                    };
                    let Ok(uv) = u64::from_str_radix(s, 16) else {
                        return Err(format!("{}: bad format\n", String::from_utf8_lossy(prog)).into_bytes());
                    };
                    val = Some(uv as i64);
                    rem = &rem[hend..];
                } else {
                    let mut oend = 0usize;
                    while oend < rem.len() && matches!(rem[oend], b'0'..=b'7') {
                        oend += 1;
                    }
                    let Ok(s) = core::str::from_utf8(&rem[..oend]) else {
                        return Err(format!("{}: bad format\n", String::from_utf8_lossy(prog)).into_bytes());
                    };
                    let Ok(uv) = u64::from_str_radix(s, 8) else {
                        return Err(format!("{}: bad format\n", String::from_utf8_lossy(prog)).into_bytes());
                    };
                    val = Some(uv as i64);
                    rem = &rem[oend..];
                }
            } else {
                let item_end = rem.iter().position(|&b| b == b',').unwrap_or(rem.len());
                let item = &rem[..item_end];
                let str_len = match item.iter().rposition(|&b| b == b'@') {
                    Some(at_pos) if at_pos + 1 < item.len() => at_pos,
                    Some(at_pos) => at_pos + 1,
                    None => item.len(),
                };
                str_val = Some(item[..str_len].to_vec());
                rem = &rem[str_len..];
            }
        }

        let mut range = bcnt;
        let mut offt_opt: Option<u64> = None;
        if rem.starts_with(b"@") {
            rem = &rem[1..];
            let mut dend = 0usize;
            while dend < rem.len() && rem[dend].is_ascii_digit() {
                dend += 1;
            }
            if dend == 0 {
                return Err(format!("{}: bad format\n", String::from_utf8_lossy(prog)).into_bytes());
            }
            let Ok(mut offt) = core::str::from_utf8(&rem[..dend]).ok().unwrap_or("").parse::<u64>() else {
                return Err(format!("{}: bad format\n", String::from_utf8_lossy(prog)).into_bytes());
            };
            rem = &rem[dend..];
            if rem.starts_with(b"-") {
                rem = &rem[1..];
                let mut eend = 0usize;
                while eend < rem.len() && rem[eend].is_ascii_digit() {
                    eend += 1;
                }
                if eend == 0 {
                    return Err(format!("{}: bad format\n", String::from_utf8_lossy(prog)).into_bytes());
                }
                let Ok(end_offt) = core::str::from_utf8(&rem[..eend]).ok().unwrap_or("").parse::<u64>() else {
                    return Err(format!("{}: bad format\n", String::from_utf8_lossy(prog)).into_bytes());
                };
                rem = &rem[eend..];
                if end_offt < offt {
                    return Err(format!(
                        "{}: bad byte count for conversion character _L\n",
                        String::from_utf8_lossy(prog)
                    )
                    .into_bytes());
                }
                range = (end_offt - offt + 1) as usize;
                while bcnt > 0 && range > bcnt {
                    if let Some(ref s) = str_val {
                        if s.len() != bcnt {
                            return Err(format!(
                                "{}: bad byte count for conversion character _L\n",
                                String::from_utf8_lossy(prog)
                            )
                            .into_bytes());
                        }
                    }
                    conds.push(ColorCond {
                        invert,
                        seq,
                        str_val: str_val.clone(),
                        val,
                        offt: Some(offt),
                        range: bcnt,
                    });
                    offt += bcnt as u64;
                    range -= bcnt;
                }
            }
            offt_opt = Some(offt);
        }

        if let Some(ref s) = str_val {
            if s.len() != range {
                return Err(format!(
                    "{}: bad byte count for conversion character _L\n",
                    String::from_utf8_lossy(prog)
                )
                .into_bytes());
            }
        }
        conds.push(ColorCond {
            invert,
            seq,
            str_val,
            val,
            offt: offt_opt,
            range,
        });
        if rem.starts_with(b",") {
            rem = &rem[1..];
        } else if !rem.is_empty() {
            return Err(format!("{}: bad format\n", String::from_utf8_lossy(prog)).into_bytes());
        }
    }
    Ok(conds)
}

fn compile_fmt_str(
    prog: &[u8],
    raw_fmt: &[u8],
    explicit_bcnt: usize,
    colors_wanted: bool,
) -> Result<Vec<Pr>, Vec<u8>> {
    let fmt = unescape_quoted(raw_fmt);
    let mut prs = Vec::new();
    let mut i = 0usize;
    let mut prefix = Vec::new();

    while i < fmt.len() {
        if fmt[i] != b'%' {
            prefix.push(fmt[i]);
            i += 1;
            continue;
        }
        if i + 1 < fmt.len() && fmt[i + 1] == b'%' {
            prefix.push(b'%');
            i += 2;
            continue;
        }
        i += 1;
        let mut zero_pad = false;
        let mut left_align = false;
        let mut alt_form = false;
        let mut plus_sign = false;
        let mut space_sign = false;
        while i < fmt.len() {
            match fmt[i] {
                b'0' => zero_pad = true,
                b'-' => left_align = true,
                b'#' => alt_form = true,
                b'+' => plus_sign = true,
                b' ' => space_sign = true,
                _ => break,
            }
            i += 1;
        }
        let mut width = 0usize;
        while i < fmt.len() && fmt[i].is_ascii_digit() {
            width = width.saturating_mul(10).saturating_add((fmt[i] - b'0') as usize);
            i += 1;
        }
        let mut prec = None;
        if i < fmt.len() && fmt[i] == b'.' {
            i += 1;
            let mut pv = 0usize;
            while i < fmt.len() && fmt[i].is_ascii_digit() {
                pv = pv.saturating_mul(10).saturating_add((fmt[i] - b'0') as usize);
                i += 1;
            }
            prec = Some(pv);
        }
        if i >= fmt.len() {
            return Err(format!(
                "{}: bad format {{{}}}\n",
                String::from_utf8_lossy(prog),
                String::from_utf8_lossy(raw_fmt)
            )
            .into_bytes());
        }

        let flags;
        let mut bcnt = explicit_bcnt;
        let conv_ch = fmt[i];
        if conv_ch == b'_' && i + 1 < fmt.len() {
            i += 1;
            let sub = fmt[i];
            match sub {
                b'a' | b'A' => {
                    if i + 1 >= fmt.len() {
                        return Err(format!("{}: bad format\n", String::from_utf8_lossy(prog)).into_bytes());
                    }
                    i += 1;
                    let base = fmt[i];
                    if !matches!(base, b'd' | b'o' | b'x') {
                        return Err(format!("{}: bad format\n", String::from_utf8_lossy(prog)).into_bytes());
                    }
                    flags = if sub == b'a' {
                        PrFlags::Address(base)
                    } else {
                        PrFlags::EAddress(base)
                    };
                    bcnt = 0;
                }
                b'c' => {
                    flags = PrFlags::CChar;
                    bcnt = 1;
                }
                b'p' => {
                    flags = PrFlags::PChar;
                    bcnt = 1;
                }
                b'u' => {
                    flags = PrFlags::UChar;
                    bcnt = 1;
                }
                _ => {
                    return Err(format!("{}: bad format\n", String::from_utf8_lossy(prog)).into_bytes());
                }
            }
        } else {
            match conv_ch {
                b'd' | b'i' => {
                    if bcnt == 0 {
                        bcnt = 4;
                    }
                    flags = PrFlags::Int(conv_ch);
                }
                b'o' | b'u' | b'x' | b'X' => {
                    if bcnt == 0 {
                        bcnt = 4;
                    }
                    flags = PrFlags::UInt(conv_ch);
                }
                b'e' | b'E' | b'f' | b'g' | b'G' => {
                    if bcnt == 0 {
                        bcnt = 8;
                    }
                    flags = PrFlags::Float;
                }
                b'c' => {
                    if bcnt == 0 {
                        bcnt = 1;
                    }
                    flags = PrFlags::Char;
                }
                b's' => {
                    if bcnt == 0 {
                        bcnt = prec.unwrap_or(0);
                    }
                    flags = PrFlags::Str;
                }
                _ => {
                    return Err(format!(
                        "{}: %{}: bad conversion character\n",
                        String::from_utf8_lossy(prog),
                        conv_ch as char
                    )
                    .into_bytes());
                }
            }
        }
        i += 1;
        let mut colorlist = Vec::new();
        if i + 1 < fmt.len() && fmt[i] == b'_' && fmt[i + 1] == b'L' {
            if fmt.get(i + 2) != Some(&b'[') {
                return Err(format!("{}: bad conversion character\n", String::from_utf8_lossy(prog)).into_bytes());
            }
            let Some(close_rel) = fmt[i + 3..].iter().position(|&b| b == b']') else {
                return Err(format!("{}: bad conversion character\n", String::from_utf8_lossy(prog)).into_bytes());
            };
            let inner = &fmt[i + 3..i + 3 + close_rel];
            if colors_wanted {
                colorlist = parse_color_conds(prog, inner, bcnt)?;
            }
            i = i + 3 + close_rel + 1;
        }
        let mut suffix = Vec::new();
        while i < fmt.len() && fmt[i] != b'%' {
            suffix.push(fmt[i]);
            i += 1;
        }
        prs.push(Pr {
            flags,
            bcnt,
            zero_pad,
            left_align,
            alt_form,
            plus_sign,
            space_sign,
            width,
            prec,
            prefix: core::mem::take(&mut prefix),
            suffix,
            nospace_trailing: 0,
            colorlist,
        });
    }

    if !prefix.is_empty() {
        prs.push(Pr {
            flags: PrFlags::Text,
            bcnt: 0,
            zero_pad: false,
            left_align: false,
            alt_form: false,
            plus_sign: false,
            space_sign: false,
            width: 0,
            prec: None,
            prefix,
            suffix: Vec::new(),
            nospace_trailing: 0,
            colorlist: Vec::new(),
        });
    }
    Ok(prs)
}

fn add_fmt(prog: &[u8], spec: &[u8], fss: &mut Vec<Fs>, colors_wanted: bool) -> Result<(), Vec<u8>> {
    let mut fus = Vec::new();
    let mut i = 0usize;
    while i < spec.len() {
        while i < spec.len() && spec[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= spec.len() {
            break;
        }
        let mut reps = 1usize;
        let mut setrep = false;
        let mut bcnt = 0usize;
        if spec[i].is_ascii_digit() {
            setrep = true;
            reps = 0;
            while i < spec.len() && spec[i].is_ascii_digit() {
                reps = reps.saturating_mul(10).saturating_add((spec[i] - b'0') as usize);
                i += 1;
            }
            if i < spec.len() && spec[i] == b'/' {
                i += 1;
                while i < spec.len() && spec[i].is_ascii_digit() {
                    bcnt = bcnt.saturating_mul(10).saturating_add((spec[i] - b'0') as usize);
                    i += 1;
                }
            }
        } else if spec[i] == b'/' {
            i += 1;
            while i < spec.len() && spec[i].is_ascii_digit() {
                bcnt = bcnt.saturating_mul(10).saturating_add((spec[i] - b'0') as usize);
                i += 1;
            }
        }
        while i < spec.len() && spec[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= spec.len() || spec[i] != b'"' {
            return Err(format!(
                "{}: bad format {{{}}}\n",
                String::from_utf8_lossy(prog),
                String::from_utf8_lossy(spec)
            )
            .into_bytes());
        }
        i += 1;
        let start = i;
        while i < spec.len() && !(spec[i] == b'"' && (i == start || spec[i - 1] != b'\\')) {
            i += 1;
        }
        if i >= spec.len() {
            return Err(format!("{}: bad format\n", String::from_utf8_lossy(prog)).into_bytes());
        }
        let raw_fmt = &spec[start..i];
        i += 1;
        let prs = compile_fmt_str(prog, raw_fmt, bcnt, colors_wanted)?;
        let fu_bcnt = if bcnt > 0 {
            bcnt
        } else {
            prs.iter().find(|p| p.bcnt > 0).map_or(0, |p| p.bcnt)
        };
        fus.push(Fu {
            reps,
            setrep,
            bcnt: fu_bcnt,
            prs,
        });
    }
    let endfu = fus
        .iter()
        .any(|fu| fu.prs.iter().any(|p| matches!(p.flags, PrFlags::EAddress(_))));
    let fs_bcnt = fus.iter().map(|fu| fu.bcnt.saturating_mul(fu.reps)).sum();
    fss.push(Fs { fus, bcnt: fs_bcnt, endfu });
    Ok(())
}

fn format_uint(val: u64, pr: &Pr, base: u8) -> String {
    let raw = match base {
        b'd' | b'u' => format!("{val}"),
        b'o' => format!("{val:o}"),
        b'x' => format!("{val:x}"),
        b'X' => format!("{val:X}"),
        _ => format!("{val}"),
    };
    let min_digits = pr.prec.unwrap_or(1);
    let mut digits = if val == 0 && pr.prec == Some(0) {
        String::new()
    } else if raw.len() < min_digits {
        let mut s = String::new();
        for _ in 0..(min_digits - raw.len()) {
            s.push('0');
        }
        s.push_str(&raw);
        s
    } else {
        raw
    };
    if pr.alt_form && val != 0 {
        if base == b'o' && !digits.starts_with('0') {
            digits.insert(0, '0');
        } else if base == b'x' {
            digits = format!("0x{digits}");
        } else if base == b'X' {
            digits = format!("0X{digits}");
        }
    }
    pad_field(digits, pr)
}

fn format_sint(val: i64, pr: &Pr) -> String {
    let neg = val < 0;
    let mag = val.unsigned_abs();
    let raw = format!("{mag}");
    let min_digits = pr.prec.unwrap_or(1);
    let digits = if raw.len() < min_digits {
        let mut s = String::new();
        for _ in 0..(min_digits - raw.len()) {
            s.push('0');
        }
        s.push_str(&raw);
        s
    } else {
        raw
    };
    let sign = if neg {
        "-"
    } else if pr.plus_sign {
        "+"
    } else if pr.space_sign {
        " "
    } else {
        ""
    };
    let combined = format!("{sign}{digits}");
    pad_field(combined, pr)
}

fn pad_field(s: String, pr: &Pr) -> String {
    if s.len() >= pr.width {
        return s;
    }
    let pad = pr.width - s.len();
    let fill = if pr.zero_pad && !pr.left_align && pr.prec.is_none() {
        '0'
    } else {
        ' '
    };
    let mut out = String::with_capacity(pr.width);
    if pr.left_align {
        out.push_str(&s);
        for _ in 0..pad {
            out.push(' ');
        }
    } else {
        for _ in 0..pad {
            out.push(fill);
        }
        out.push_str(&s);
    }
    out
}

fn read_le_uint(slice: &[u8]) -> u64 {
    let mut v = 0u64;
    for (idx, &b) in slice.iter().enumerate() {
        v |= u64::from(b) << (idx * 8);
    }
    v
}

fn read_le_sint(slice: &[u8]) -> i64 {
    match slice.len() {
        1 => (slice[0] as i8) as i64,
        2 => i16::from_le_bytes([slice[0], slice[1]]) as i64,
        4 => i32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]) as i64,
        _ => {
            let mut b = [0u8; 8];
            b[..slice.len().min(8)].copy_from_slice(&slice[..slice.len().min(8)]);
            i64::from_le_bytes(b)
        }
    }
}

fn emit_pr_suffix(out: &mut Vec<u8>, pr: &Pr, last_rep: bool) {
    let trim = if last_rep { pr.nospace_trailing } else { 0 };
    let end = pr.suffix.len().saturating_sub(trim);
    out.extend_from_slice(&pr.suffix[..end]);
}

fn eval_color_cond<'a>(pr: &'a Pr, unit: &[u8], cur_abs: u64) -> Option<&'a [u8]> {
    for clr in &pr.colorlist {
        let offt = clr.offt.unwrap_or(cur_abs);
        if offt < cur_abs || offt + (clr.range as u64) > cur_abs + (pr.bcnt as u64) {
            continue;
        }
        let rel = (offt - cur_abs) as usize;
        let mut matched = false;
        if let Some(ref s) = clr.str_val {
            if !matches!(pr.flags, PrFlags::Address(_) | PrFlags::EAddress(_))
                && rel + clr.range <= unit.len()
                && &unit[rel..rel + clr.range] == s.as_slice()
            {
                matched = true;
            }
        } else if let Some(target_v) = clr.val {
            if matches!(pr.flags, PrFlags::Address(_) | PrFlags::EAddress(_)) {
                if (cur_abs as i64) == target_v {
                    matched = true;
                }
            } else if clr.range <= 8 && rel + clr.range <= unit.len() {
                let mut raw8 = [0u8; 8];
                raw8[..clr.range].copy_from_slice(&unit[rel..rel + clr.range]);
                if i64::from_le_bytes(raw8) == target_v {
                    matched = true;
                }
            }
        } else {
            return Some(clr.seq);
        }
        if matched ^ clr.invert {
            return Some(clr.seq);
        }
    }
    None
}

fn render_block(
    fss: &[Fs],
    block: &[u8],
    block_addr: u64,
    eaddress: u64,
    out: &mut Vec<u8>,
) {
    for fs in fss {
        if fs.endfu {
            continue;
        }
        let mut cursor = 0usize;
        for fu in &fs.fus {
            for rep in 0..fu.reps {
                let last_rep = rep + 1 == fu.reps;
                for pr in &fu.prs {
                    let cur_abs = block_addr + cursor as u64;
                    if pr.bcnt > 0 && cur_abs >= eaddress {
                        out.extend_from_slice(&pr.prefix);
                        for _ in 0..pr.width {
                            out.push(b' ');
                        }
                        emit_pr_suffix(out, pr, last_rep);
                        cursor += pr.bcnt;
                        continue;
                    }
                    let unit = if pr.bcnt > 0 {
                        let end = (cursor + pr.bcnt).min(block.len());
                        &block[cursor..end]
                    } else {
                        &[]
                    };
                    let color = eval_color_cond(pr, unit, cur_abs);
                    if let Some(seq) = color {
                        out.extend_from_slice(seq);
                    }
                    out.extend_from_slice(&pr.prefix);
                    match pr.flags {
                        PrFlags::Address(base) | PrFlags::EAddress(base) => {
                            out.extend_from_slice(format_uint(cur_abs, pr, base).as_bytes());
                        }
                        PrFlags::UInt(base) => {
                            let end = (cursor + pr.bcnt).min(block.len());
                            let val = read_le_uint(&block[cursor..end]);
                            out.extend_from_slice(format_uint(val, pr, base).as_bytes());
                        }
                        PrFlags::Int(_) => {
                            let end = (cursor + pr.bcnt).min(block.len());
                            let val = read_le_sint(&block[cursor..end]);
                            out.extend_from_slice(format_sint(val, pr).as_bytes());
                        }
                        PrFlags::Char => {
                            out.push(block[cursor]);
                        }
                        PrFlags::PChar => {
                            let b = block[cursor];
                            out.push(if (0x20..=0x7e).contains(&b) { b } else { b'.' });
                        }
                        PrFlags::CChar => {
                            let b = block[cursor];
                            let s = match b {
                                0 => String::from("\\0"),
                                0x07 => String::from("\\a"),
                                0x08 => String::from("\\b"),
                                0x0c => String::from("\\f"),
                                b'\n' => String::from("\\n"),
                                b'\r' => String::from("\\r"),
                                b'\t' => String::from("\\t"),
                                0x0b => String::from("\\v"),
                                0x20..=0x7e => format!("{}", b as char),
                                _ => format!("{b:03o}"),
                            };
                            out.extend_from_slice(pad_field(s, pr).as_bytes());
                        }
                        PrFlags::UChar => {
                            const NAMES: [&str; 32] = [
                                "nul", "soh", "stx", "etx", "eot", "enq", "ack", "bel",
                                "bs", "ht", "lf", "vt", "ff", "cr", "so", "si",
                                "dle", "dc1", "dc2", "dc3", "dc4", "nak", "syn", "etb",
                                "can", "em", "sub", "esc", "fs", "gs", "rs", "us",
                            ];
                            let b = block[cursor];
                            let s = if b < 32 {
                                String::from(NAMES[b as usize])
                            } else if b == 0x7f {
                                String::from("del")
                            } else if b < 0x7f {
                                format!("{}", b as char)
                            } else {
                                format!("{b:03x}")
                            };
                            out.extend_from_slice(pad_field(s, pr).as_bytes());
                        }
                        PrFlags::Float => {
                            let f = if pr.bcnt == 4 && cursor + 4 <= block.len() {
                                f32::from_le_bytes([block[cursor], block[cursor + 1], block[cursor + 2], block[cursor + 3]]) as f64
                            } else if cursor + 8 <= block.len() {
                                f64::from_le_bytes([
                                    block[cursor], block[cursor + 1], block[cursor + 2], block[cursor + 3],
                                    block[cursor + 4], block[cursor + 5], block[cursor + 6], block[cursor + 7],
                                ])
                            } else {
                                0.0
                            };
                            let s = format!("{f}");
                            out.extend_from_slice(pad_field(s, pr).as_bytes());
                        }
                        PrFlags::Str => {
                            let end = (cursor + pr.bcnt).min(block.len());
                            let raw = &block[cursor..end];
                            let nul = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
                            let s = String::from_utf8_lossy(&raw[..nul]).into_owned();
                            out.extend_from_slice(pad_field(s, pr).as_bytes());
                        }
                        PrFlags::Text => {}
                    }
                    if color.is_some() {
                        out.extend_from_slice(b"\x1b[0m");
                    }
                    emit_pr_suffix(out, pr, last_rep);
                    cursor += pr.bcnt;
                }
            }
        }
    }
}

fn render_end_address(fss: &[Fs], eaddress: u64, out: &mut Vec<u8>) {
    for fs in fss {
        if !fs.endfu {
            continue;
        }
        for fu in &fs.fus {
            for pr in &fu.prs {
                let color = eval_color_cond(pr, &[], eaddress);
                if let Some(seq) = color {
                    out.extend_from_slice(seq);
                }
                out.extend_from_slice(&pr.prefix);
                if let PrFlags::EAddress(base) = pr.flags {
                    out.extend_from_slice(format_uint(eaddress, pr, base).as_bytes());
                }
                if color.is_some() {
                    out.extend_from_slice(b"\x1b[0m");
                }
                out.extend_from_slice(&pr.suffix);
            }
        }
    }
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let prog = short_program_name(program_name);
    let parsed = match parse_getopt_long(
        prog,
        args,
        &SPECS,
        GetoptMode::Permute,
        is_posixly_correct(sys),
        current_locale(sys),
    ) {
        Ok(p) => p,
        Err(e) => {
            let _ = emit_stderr(sys, &e.stderr);
            return 1;
        }
    };

    let mut colors_wanted = sys.is_tty(1);
    for ev in &parsed.events {
        if let OptEvent::Option { val, arg } = ev {
            if *val == b'L' as i32 {
                colors_wanted = match arg.as_deref() {
                    None | Some(b"auto") => sys.is_tty(1),
                    Some(b"always") => true,
                    Some(b"never") => false,
                    Some(m) => {
                        let msg = format!(
                            "{}: unsupported color mode: {}\n",
                            String::from_utf8_lossy(prog),
                            String::from_utf8_lossy(m)
                        );
                        let _ = emit_stderr(sys, msg.as_bytes());
                        return 1;
                    }
                };
            }
        }
    }

    let mut fss: Vec<Fs> = Vec::new();
    let mut skip = 0u64;
    let mut limit: Option<u64> = None;
    let mut no_squeezing = false;

    for ev in parsed.events {
        match ev {
            OptEvent::Help => {
                let h = format_help(prog);
                return emit_out(sys, prog, &h);
            }
            OptEvent::Version => {
                let v = format_ul_version(prog);
                return emit_out(sys, prog, &v);
            }
            OptEvent::Option { val, arg } => match val as u8 {
                b'b' => {
                    let _ = add_fmt(prog, br#""%07.7_Ax\n""#, &mut fss, colors_wanted);
                    let _ = add_fmt(prog, br#""%07.7_ax " 16/1 "%03o " "\n""#, &mut fss, colors_wanted);
                }
                b'X' => {
                    let _ = add_fmt(prog, br#""%07.7_Ax\n""#, &mut fss, colors_wanted);
                    let _ = add_fmt(prog, br#""%07.7_ax " 16/1 " %02x " "\n""#, &mut fss, colors_wanted);
                }
                b'c' => {
                    let _ = add_fmt(prog, br#""%07.7_Ax\n""#, &mut fss, colors_wanted);
                    let _ = add_fmt(prog, br#""%07.7_ax " 16/1 "%3_c " "\n""#, &mut fss, colors_wanted);
                }
                b'C' => {
                    let _ = add_fmt(prog, br#""%08.8_Ax\n""#, &mut fss, colors_wanted);
                    let _ = add_fmt(prog, br#""%08.8_ax  " 8/1 "%02x " "  " 8/1 "%02x " "#, &mut fss, colors_wanted);
                    let _ = add_fmt(prog, br#""  |" 16/1 "%_p" "|\n""#, &mut fss, colors_wanted);
                }
                b'd' => {
                    let _ = add_fmt(prog, br#""%07.7_Ax\n""#, &mut fss, colors_wanted);
                    let _ = add_fmt(prog, br#""%07.7_ax " 8/2 "  %05u " "\n""#, &mut fss, colors_wanted);
                }
                b'o' => {
                    let _ = add_fmt(prog, br#""%07.7_Ax\n""#, &mut fss, colors_wanted);
                    let _ = add_fmt(prog, br#""%07.7_ax " 8/2 " %06o " "\n""#, &mut fss, colors_wanted);
                }
                b'x' => {
                    let _ = add_fmt(prog, br#""%07.7_Ax\n""#, &mut fss, colors_wanted);
                    let _ = add_fmt(prog, br#""%07.7_ax " 8/2 "   %04x " "\n""#, &mut fss, colors_wanted);
                }
                b'L' => {}
                b'e' => {
                    if let Err(err) = add_fmt(prog, arg.unwrap_or(b""), &mut fss, colors_wanted) {
                        let _ = emit_stderr(sys, &err);
                        return 1;
                    }
                }
                b'f' => {
                    let path = arg.unwrap_or(b"");
                    let data = match sys.read_file(path) {
                        Ok(d) => d,
                        Err(e) => {
                            let msg = format_error(prog, Some(e), path);
                            let _ = emit_stderr(sys, &msg);
                            return 1;
                        }
                    };
                    for line in data.split(|&b| b == b'\n') {
                        let trimmed = line.trim_ascii();
                        if trimmed.is_empty() || trimmed.starts_with(b"#") {
                            continue;
                        }
                        if let Err(err) = add_fmt(prog, trimmed, &mut fss, colors_wanted) {
                            let _ = emit_stderr(sys, &err);
                            return 1;
                        }
                    }
                }
                b'n' => match parse_ul_size_or_err(prog, arg.unwrap_or(b""), b"failed to parse length") {
                    Ok(v) => limit = Some(v),
                    Err(err) => {
                        let _ = emit_stderr(sys, &err);
                        return 1;
                    }
                },
                b's' => match parse_ul_size_or_err(prog, arg.unwrap_or(b""), b"failed to parse offset") {
                    Ok(v) => skip = v,
                    Err(err) => {
                        let _ = emit_stderr(sys, &err);
                        return 1;
                    }
                },
                b'v' => no_squeezing = true,
                b'h' => {
                    let h = format_help(prog);
                    return emit_out(sys, prog, &h);
                }
                b'V' => {
                    let v = format_ul_version(prog);
                    return emit_out(sys, prog, &v);
                }
                _ => {}
            },
        }
    }

    if fss.is_empty() {
        let _ = add_fmt(prog, br#""%07.7_Ax\n""#, &mut fss, colors_wanted);
        let _ = add_fmt(prog, br#""%07.7_ax " 8/2 "%04x " "\n""#, &mut fss, colors_wanted);
    }

    let blocksize = fss
        .iter()
        .filter(|fs| !fs.endfu)
        .map(|fs| fs.bcnt)
        .max()
        .unwrap_or(0);
    if blocksize == 0 {
        let msg = format!(
            "{}: all input file formats failed\n",
            String::from_utf8_lossy(prog)
        );
        let _ = emit_stderr(sys, msg.as_bytes());
        return 1;
    }

    // Rewrite rules: expand auto-repeated trailing format units and compute nospace trimming.
    for fs in &mut fss {
        if fs.endfu {
            continue;
        }
        if fs.bcnt < blocksize {
            if let Some(last_fu) = fs.fus.last_mut() {
                if !last_fu.setrep && last_fu.bcnt > 0 {
                    last_fu.reps += (blocksize - fs.bcnt) / last_fu.bcnt;
                    fs.bcnt = blocksize;
                }
            }
        }
        for fu in &mut fs.fus {
            if fu.reps > 1 {
                if let Some(last_pr) = fu.prs.last_mut() {
                    let trailing_spaces = last_pr
                        .suffix
                        .iter()
                        .rev()
                        .take_while(|&&b| b == b' ')
                        .count();
                    last_pr.nospace_trailing = trailing_spaces;
                }
            }
        }
    }

    let mut data = Vec::new();
    let mut exit_code = 0i32;
    let mut rem_skip = skip;
    let mut rem_limit = limit;
    let mut buf = [0u8; 65536];

    let read_stream = |sys: &mut dyn Sys,
                       fd_opt: Option<i32>,
                       rem_skip: &mut u64,
                       rem_limit: &mut Option<u64>,
                       dst: &mut Vec<u8>,
                       buf: &mut [u8]|
     -> Result<(), i32> {
        if *rem_skip > 0 {
            if let Some(fd) = fd_opt {
                if let Ok(st) = sys.fstat_fd(fd) {
                    if (st.mode & 0o170000) == 0o100000 && st.size >= 0 {
                        let fsz = st.size as u64;
                        if *rem_skip >= fsz {
                            *rem_skip -= fsz;
                            return Ok(());
                        }
                    }
                }
                if sys.lseek_set(fd, *rem_skip as i64).is_ok() {
                    *rem_skip = 0;
                }
            }
        }
        loop {
            if let Some(0) = *rem_limit {
                break;
            }
            let max_chunk = if *rem_skip > 0 {
                (*rem_skip).min(buf.len() as u64) as usize
            } else {
                rem_limit.map_or(buf.len(), |r| r.min(buf.len() as u64) as usize)
            };
            if max_chunk == 0 {
                break;
            }
            let n = match fd_opt {
                Some(fd) => sys.read_fd(fd, &mut buf[..max_chunk]),
                None => sys.read_stdin(&mut buf[..max_chunk]),
            }?;
            if n == 0 {
                break;
            }
            if *rem_skip > 0 {
                *rem_skip -= n as u64;
            } else {
                dst.extend_from_slice(&buf[..n]);
                if let Some(ref mut r) = *rem_limit {
                    *r -= n as u64;
                }
            }
        }
        Ok(())
    };

    if parsed.operands.is_empty() {
        if let Err(e) = read_stream(sys, None, &mut rem_skip, &mut rem_limit, &mut data, &mut buf) {
            let msg = format_error(prog, Some(e), b"stdin");
            let _ = emit_stderr(sys, &msg);
            return 1;
        }
    } else {
        for path in &parsed.operands {
            if let Some(0) = rem_limit {
                break;
            }
            match sys.open_ro_flags(path, false) {
                Ok(fd) => {
                    let r = read_stream(sys, Some(fd), &mut rem_skip, &mut rem_limit, &mut data, &mut buf);
                    let _ = sys.close_fd(fd);
                    if let Err(e) = r {
                        let msg = format_error(prog, Some(e), path);
                        let _ = emit_stderr(sys, &msg);
                        exit_code = 1;
                    }
                }
                Err(e) => {
                    let msg = format_error(prog, Some(e), path);
                    let _ = emit_stderr(sys, &msg);
                    exit_code = 1;
                }
            }
        }
    }

    if data.is_empty() {
        return exit_code;
    }

    let base_addr = skip;
    let eaddress = base_addr + data.len() as u64;
    let mut out = Vec::new();
    let mut prev_block: Option<&[u8]> = None;
    let mut dup_printed = false;
    let mut offset = 0usize;

    while offset < data.len() {
        let end = (offset + blocksize).min(data.len());
        let chunk = &data[offset..end];
        let is_full = chunk.len() == blocksize;
        if !no_squeezing && is_full && prev_block == Some(chunk) {
            if !dup_printed {
                out.extend_from_slice(b"*\n");
                dup_printed = true;
            }
        } else {
            dup_printed = false;
            prev_block = if is_full { Some(chunk) } else { None };
            render_block(&fss, chunk, base_addr + offset as u64, eaddress, &mut out);
        }
        if out.len() >= 32768 {
            if emit_out(sys, prog, &out) != 0 {
                return 1;
            }
            out.clear();
        }
        offset = end;
    }
    render_end_address(&fss, eaddress, &mut out);

    if emit_out(sys, prog, &out) != 0 {
        return 1;
    }
    exit_code
}
