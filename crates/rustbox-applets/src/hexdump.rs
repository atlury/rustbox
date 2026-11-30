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

fn compile_fmt_str(prog: &[u8], raw_fmt: &[u8], explicit_bcnt: usize) -> Result<Vec<Pr>, Vec<u8>> {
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
        });
    }
    Ok(prs)
}

fn add_fmt(prog: &[u8], spec: &[u8], fss: &mut Vec<Fs>) -> Result<(), Vec<u8>> {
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
        let prs = compile_fmt_str(prog, raw_fmt, bcnt)?;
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
                out.extend_from_slice(&pr.prefix);
                if let PrFlags::EAddress(base) = pr.flags {
                    out.extend_from_slice(format_uint(eaddress, pr, base).as_bytes());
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
                    let _ = add_fmt(prog, br#""%07.7_Ax\n""#, &mut fss);
                    let _ = add_fmt(prog, br#""%07.7_ax " 16/1 "%03o " "\n""#, &mut fss);
                }
                b'X' => {
                    let _ = add_fmt(prog, br#""%07.7_Ax\n""#, &mut fss);
                    let _ = add_fmt(prog, br#""%07.7_ax " 16/1 " %02x " "\n""#, &mut fss);
                }
                b'c' => {
                    let _ = add_fmt(prog, br#""%07.7_Ax\n""#, &mut fss);
                    let _ = add_fmt(prog, br#""%07.7_ax " 16/1 "%3_c " "\n""#, &mut fss);
                }
                b'C' => {
                    let _ = add_fmt(prog, br#""%08.8_Ax\n""#, &mut fss);
                    let _ = add_fmt(prog, br#""%08.8_ax  " 8/1 "%02x " "  " 8/1 "%02x " "#, &mut fss);
                    let _ = add_fmt(prog, br#""  |" 16/1 "%_p" "|\n""#, &mut fss);
                }
                b'd' => {
                    let _ = add_fmt(prog, br#""%07.7_Ax\n""#, &mut fss);
                    let _ = add_fmt(prog, br#""%07.7_ax " 8/2 "  %05u " "\n""#, &mut fss);
                }
                b'o' => {
                    let _ = add_fmt(prog, br#""%07.7_Ax\n""#, &mut fss);
                    let _ = add_fmt(prog, br#""%07.7_ax " 8/2 " %06o " "\n""#, &mut fss);
                }
                b'x' => {
                    let _ = add_fmt(prog, br#""%07.7_Ax\n""#, &mut fss);
                    let _ = add_fmt(prog, br#""%07.7_ax " 8/2 "   %04x " "\n""#, &mut fss);
                }
                b'L' => {
                    if let Some(m) = arg {
                        if !matches!(m, b"auto" | b"always" | b"never") {
                            let msg = format!(
                                "{}: unsupported color mode: {}\n",
                                String::from_utf8_lossy(prog),
                                String::from_utf8_lossy(m)
                            );
                            let _ = emit_stderr(sys, msg.as_bytes());
                            return 1;
                        }
                    }
                }
                b'e' => {
                    if let Err(err) = add_fmt(prog, arg.unwrap_or(b""), &mut fss) {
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
                        if let Err(err) = add_fmt(prog, trimmed, &mut fss) {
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
        let _ = add_fmt(prog, br#""%07.7_Ax\n""#, &mut fss);
        let _ = add_fmt(prog, br#""%07.7_ax " 8/2 "%04x " "\n""#, &mut fss);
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

    let mut input = Vec::new();
    let mut exit_code = 0i32;
    if parsed.operands.is_empty() {
        let mut tmp = [0u8; 8192];
        loop {
            match sys.read_stdin(&mut tmp) {
                Ok(0) => break,
                Ok(n) => input.extend_from_slice(&tmp[..n]),
                Err(e) => {
                    let msg = format_error(prog, Some(e), b"stdin");
                    let _ = emit_stderr(sys, &msg);
                    return 1;
                }
            }
        }
    } else {
        for path in &parsed.operands {
            match sys.read_file(path) {
                Ok(mut d) => input.append(&mut d),
                Err(e) => {
                    let msg = format_error(prog, Some(e), path);
                    let _ = emit_stderr(sys, &msg);
                    exit_code = 1;
                }
            }
        }
    }

    let start = (skip as usize).min(input.len());
    let sliced = &input[start..];
    let take_len = limit.map_or(sliced.len(), |l| (l as usize).min(sliced.len()));
    let data = &sliced[..take_len];
    if data.is_empty() {
        return exit_code;
    }

    let base_addr = start as u64;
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
        offset = end;
    }
    render_end_address(&fss, eaddress, &mut out);

    if emit_out(sys, prog, &out) != 0 {
        return 1;
    }
    exit_code
}
