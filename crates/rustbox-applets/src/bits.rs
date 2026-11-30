// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    bits_apply_and, bits_apply_clear, bits_apply_or, bits_apply_xor, bitset_clear, bitset_get,
    cpulist_create, cpulist_parse, cpumask_create, cpumask_create_raw, cpumask_parse, cpuset_nbits,
    format_ul_version, format_ul_warn, format_ul_warnx, parse_ul_u64_or_err,
};
use rustbox_sys::Sys;

use crate::common::{
    current_locale, emit_stderr, is_posixly_correct, read_all_stdin, write_stdout_checked,
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum OutputMode {
    Binary,
    GroupedMask,
    List,
    Mask,
}

const SPECS: [OptSpec<'static>; 7] = [
    OptSpec {
        long: "version",
        short: Some(b'V'),
        arg_kind: OptArgKind::None,
        val: b'V' as i32,
    },
    OptSpec {
        long: "help",
        short: Some(b'h'),
        arg_kind: OptArgKind::None,
        val: b'h' as i32,
    },
    OptSpec {
        long: "width",
        short: Some(b'w'),
        arg_kind: OptArgKind::Required,
        val: b'w' as i32,
    },
    OptSpec {
        long: "mask",
        short: Some(b'm'),
        arg_kind: OptArgKind::None,
        val: b'm' as i32,
    },
    OptSpec {
        long: "grouped-mask",
        short: Some(b'g'),
        arg_kind: OptArgKind::None,
        val: b'g' as i32,
    },
    OptSpec {
        long: "binary",
        short: Some(b'b'),
        arg_kind: OptArgKind::None,
        val: b'b' as i32,
    },
    OptSpec {
        long: "list",
        short: Some(b'l'),
        arg_kind: OptArgKind::None,
        val: b'l' as i32,
    },
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let short = short_program_name(program_name);
    let mut out = Vec::new();
    out.extend_from_slice(b"\nUsage:\n ");
    out.extend_from_slice(short);
    out.extend_from_slice(
        b" [options] [<mask_or_list>...]\n\nConvert bit masks from/to various formats.\n\nArguments:\n <mask_or_list>      bits specified as a hex mask (e.g. 0xeec2)\n                       or as a comma-separated list of bit IDs\n\n If not specified, arguments will be read from stdin.\n\nOptions:\n -h, --help          display this help\n -V, --version       display version\n -w <num>, --width <num>\n                     maximum width of bit masks (default 8192)\n\nOutput modes:\n -m, --mask          display bits as a hex mask value (default)\n -g, --grouped-mask  display bits as a hex mask value in 32bit\n                       comma separated groups\n -b, --binary        display bits as a binary mask value\n -l, --list          display bits as a compressed list of bit IDs\n\nFor more details see bits(1).\n",
    );
    out
}

fn trim_right_ws(mut s: &[u8]) -> &[u8] {
    while let Some(&b) = s.last() {
        if matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c) {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

fn parse_and_apply(
    program_name: &[u8],
    cmdline_arg: &[u8],
    all_bits: &mut [u64],
    width: usize,
    sys: &mut dyn Sys,
) -> Result<(), i32> {
    let nbits = cpuset_nbits(width);
    let (op, mut arg) = if let Some(rest) = cmdline_arg.strip_prefix(b"&") {
        (b'&', rest)
    } else if let Some(rest) = cmdline_arg.strip_prefix(b"^") {
        (b'^', rest)
    } else if let Some(rest) = cmdline_arg.strip_prefix(b"~") {
        (b'~', rest)
    } else if let Some(rest) = cmdline_arg.strip_prefix(b"|") {
        (b'|', rest)
    } else {
        (b'|', cmdline_arg)
    };

    let mut bits = if arg.starts_with(b",") || arg.starts_with(b"0x") {
        if let Some(rest) = arg.strip_prefix(b",") {
            arg = rest;
        }
        match cpumask_parse(arg, nbits) {
            Ok(v) => v,
            Err(()) => {
                let mut msg = b"error: invalid bit mask: ".to_vec();
                msg.extend_from_slice(cmdline_arg);
                emit_stderr(sys, &format_ul_warnx(program_name, &msg));
                return Err(1);
            }
        }
    } else {
        let (v, _rc) = cpulist_parse(arg, nbits, true);
        v
    };

    for n in width..nbits {
        bitset_clear(&mut bits, n);
    }

    for (dst, &src) in all_bits.iter_mut().zip(bits.iter()) {
        *dst = match op {
            b'&' => bits_apply_and(*dst, src),
            b'|' => bits_apply_or(*dst, src),
            b'^' => bits_apply_xor(*dst, src),
            b'~' => bits_apply_clear(*dst, src),
            _ => *dst,
        };
    }

    Ok(())
}

fn format_output(words: &[u64], width: usize, mode: OutputMode) -> Vec<u8> {
    let nbits = cpuset_nbits(width);
    let mut out = Vec::new();
    let is_empty = words.iter().all(|&w| w == 0);
    if is_empty {
        match mode {
            OutputMode::Mask => out.extend_from_slice(b"0x0\n"),
            OutputMode::GroupedMask => out.extend_from_slice(b"0\n"),
            OutputMode::Binary => out.extend_from_slice(b"0b0\n"),
            OutputMode::List => {}
        }
        return out;
    }

    match mode {
        OutputMode::Mask => {
            out.extend_from_slice(b"0x");
            out.extend_from_slice(&cpumask_create(words, nbits));
            out.push(b'\n');
        }
        OutputMode::GroupedMask => {
            let raw = cpumask_create_raw(words, nbits);
            let mut n = raw.iter().position(|&b| b != b'0').unwrap_or(raw.len());
            let mut started = false;
            while n < raw.len() {
                if started && (n % 8) == 0 {
                    out.push(b',');
                }
                if raw[n] != b'0' {
                    started = true;
                }
                out.push(raw[n]);
                n += 1;
            }
            out.push(b'\n');
        }
        OutputMode::Binary => {
            out.extend_from_slice(b"0b");
            let mut started = false;
            let mut n = width;
            while n > 0 {
                n -= 1;
                if started && ((n + 1) % 4) == 0 {
                    out.push(b'_');
                }
                if bitset_get(words, n) {
                    started = true;
                    out.push(b'1');
                } else if started {
                    out.push(b'0');
                }
            }
            out.push(b'\n');
        }
        OutputMode::List => {
            out.extend_from_slice(&cpulist_create(words, nbits));
            out.push(b'\n');
        }
    }
    out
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

    let mut mode = OutputMode::Mask;
    let mut width: usize = 8192;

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
                let text = format_ul_version(program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Option { val, arg } => match val {
                x if x == b'h' as i32 => {
                    let text = help_text(program_name);
                    return match write_stdout_checked(sys, program_name, &text, 1) {
                        Ok(()) => 0,
                        Err(code) => code,
                    };
                }
                x if x == b'V' as i32 => {
                    let text = format_ul_version(program_name);
                    return match write_stdout_checked(sys, program_name, &text, 1) {
                        Ok(()) => 0,
                        Err(code) => code,
                    };
                }
                x if x == b'm' as i32 => mode = OutputMode::Mask,
                x if x == b'g' as i32 => mode = OutputMode::GroupedMask,
                x if x == b'b' as i32 => mode = OutputMode::Binary,
                x if x == b'l' as i32 => mode = OutputMode::List,
                x if x == b'w' as i32 => {
                    let raw = arg.unwrap_or_default();
                    let w = match parse_ul_u64_or_err(program_name, raw, b"invalid --width") {
                        Ok(v) if v <= (128 * 1024) as u64 => v as usize,
                        Ok(_) => {
                            let mut msg = b"invalid --width: '".to_vec();
                            msg.extend_from_slice(raw);
                            msg.push(b'\'');
                            emit_stderr(sys, &format_ul_warn(program_name, &msg, 34));
                            return 1;
                        }
                        Err(err) => {
                            emit_stderr(sys, &err);
                            return 1;
                        }
                    };
                    if w == 0 {
                        emit_stderr(sys, &format_ul_warnx(program_name, b"invalid --width"));
                        return 1;
                    }
                    width = w;
                }
                _ => {}
            },
        }
    }

    let stdin_data;
    let tokens: Vec<&[u8]> = if parsed.operands.is_empty() {
        stdin_data = match read_all_stdin(sys) {
            Ok(d) => d,
            Err(errno) => {
                emit_stderr(sys, &format_ul_warn(program_name, b"stdin", errno));
                return 1;
            }
        };
        if stdin_data.is_empty() {
            Vec::new()
        } else {
            let mut list = Vec::new();
            let mut start = 0usize;
            for (idx, &b) in stdin_data.iter().enumerate() {
                if b == b'\n' {
                    list.push(trim_right_ws(&stdin_data[start..idx + 1]));
                    start = idx + 1;
                }
            }
            if start < stdin_data.len() {
                list.push(trim_right_ws(&stdin_data[start..]));
            }
            list
        }
    } else {
        parsed.operands
    };

    let nbits = cpuset_nbits(width);
    let mut all_bits = vec![0u64; nbits / 64];

    for tok in tokens {
        if let Err(code) = parse_and_apply(program_name, tok, &mut all_bits, width, sys) {
            return code;
        }
    }

    let rendered = format_output(&all_bits, width, mode);
    match write_stdout_checked(sys, program_name, &rendered, 1) {
        Ok(()) => 0,
        Err(code) => code,
    }
}
