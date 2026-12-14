// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::acl_xattr::{
    decode_setfattr_value, encode_base64_prefixed, encode_hex_prefixed, quote_attr_text,
    unquote_attr_text, xquote_path,
};
use rustbox_core::diag::{append_strerror, short_program_name};
use rustbox_core::getopt::{GetoptMode, OptEvent, OptSpec, parse_getopt_long};
use rustbox_sedes::compat::{RegexSyntax, compile_regex};
use rustbox_sys::primitives::{AttrOp, Sys};

use super::acl_tools::strip_abs_display;
use crate::common::{
    attr_walk, current_locale, emit_out, emit_path_errno, emit_stderr, is_posixly_correct,
    write_stdout_checked,
};

const ATTR_USAGE: &[u8] = b"\
Usage: attr [-LRSq] -s attrname [-V attrvalue] pathname  # set value
       attr [-LRSq] -g attrname pathname                 # get value
       attr [-LRSq] -r attrname pathname                 # remove attr
       attr [-LRq]  -l pathname                          # list attrs\x20
      -s reads a value from stdin and -g writes a value to stdout\n";

const GETFATTR_HELP: &[u8] = b"\
getfattr 2.6.0 -- get extended attributes
Usage: getfattr [-hRLP] [-n name|-d] [-e en] [-m pattern] path...
  -n, --name=name         get the named extended attribute value
  -d, --dump              get all extended attribute values
  -e, --encoding=...      encode values (as 'text', 'hex' or 'base64')
  -m, --match=pattern     only get attributes with names matching pattern
      --only-values       print the bare values only
  -h, --no-dereference    do not dereference symbolic links
      --one-file-system   skip files on different filesystems
      --absolute-names    don't strip leading '/' in pathnames
  -R, --recursive         recurse into subdirectories
  -L, --logical           logical walk, follow symbolic links
  -P  --physical          physical walk, do not follow symbolic links
      --version           print version and exit
      --help              this help text\n";

const SETFATTR_HELP: &[u8] = b"\
setfattr 2.6.0 -- set extended attributes
Usage: setfattr {-n name} [-v value] [-h] file...
       setfattr {-x name} [-h] file...
  -n, --name=name         set the value of the named extended attribute
  -x, --remove=name       remove the named extended attribute
  -v, --value=value       use value as the attribute value
  -h, --no-dereference    do not dereference symbolic links
      --raw               attribute value is not encoded
      --version           print version and exit
      --help              this help text\n";

const GETFATTR_SPECS: [OptSpec<'static>; 13] = [
    OptSpec::req("name", b'n'),
    OptSpec::flag("dump", b'd'),
    OptSpec::req("encoding", b'e'),
    OptSpec::req("match", b'm'),
    OptSpec::long_flag("only-values", 256),
    OptSpec::flag("no-dereference", b'h'),
    OptSpec::long_flag("one-file-system", 257),
    OptSpec::long_flag("absolute-names", 258),
    OptSpec::flag("recursive", b'R'),
    OptSpec::flag("logical", b'L'),
    OptSpec::flag("physical", b'P'),
    OptSpec::short_flag(b'V'),
    OptSpec::short_flag(b'v'),
];

const SETFATTR_SPECS: [OptSpec<'static>; 7] = [
    OptSpec::req("name", b'n'),
    OptSpec::req("remove", b'x'),
    OptSpec::req("value", b'v'),
    OptSpec::flag("no-dereference", b'h'),
    OptSpec::flag("physical", b'P'),
    OptSpec::long_req("restore", 256),
    OptSpec::long_flag("raw", 257),
];

fn emit_errno_msg(sys: &mut Sys, prefix: &[u8], errno: i32) {
    let mut msg = Vec::new();
    push_bytes!(msg, prefix, b": ");
    append_strerror(&mut msg, errno);
    msg.push(b'\n');
    emit_stderr(sys, &msg);
}

pub fn run_attr(program_name: &[u8], args: &[&[u8]], sys: &mut Sys) -> i32 {
    let prog = short_program_name(program_name);
    let (mut op, mut attr_name, mut attr_val): (Option<u8>, Option<Vec<u8>>, Option<Vec<u8>>) = (None, None, None);
    let (mut follow, mut verbose, mut stop_opts) = (false, true, false);
    let mut ns_prefix: &[u8] = b"user.";
    let mut operands: Vec<&[u8]> = Vec::new();
    let mut i = 0usize;

    let fail_usage = |sys: &mut Sys, msg: &[u8]| -> i32 {
        emit_stderr(sys, msg);
        emit_stderr(sys, ATTR_USAGE);
        1
    };

    while i < args.len() {
        let arg = args[i];
        if !stop_opts && arg == b"--" {
            stop_opts = true;
            i += 1;
            continue;
        }
        if !stop_opts && arg.starts_with(b"-") && arg.len() > 1 {
            let mut pos = 1usize;
            while pos < arg.len() {
                let ch = arg[pos];
                match ch {
                    b'L' => follow = true,
                    b'R' => ns_prefix = b"trusted.",
                    b'S' => ns_prefix = b"security.",
                    b'q' => verbose = false,
                    b'l' if op.is_none() => op = Some(b'l'),
                    b'l' => return fail_usage(sys, b"Only one of -s, -g, -r, or -l allowed\n"),
                    b's' | b'g' | b'r' | b'V' => {
                        if ch != b'V' && op.is_some() {
                            return fail_usage(sys, b"Only one of -s, -g, -r, or -l allowed\n");
                        }
                        let val = if pos + 1 < arg.len() {
                            &arg[pos + 1..]
                        } else if i + 1 < args.len() {
                            i += 1;
                            args[i]
                        } else {
                            let mut err = Vec::new();
                            push_bytes!(err, prog, b": option requires an argument -- '", ch, b"'\nUnrecognized option: ?\n");
                            return fail_usage(sys, &err);
                        };
                        if ch == b'V' {
                            attr_val = Some(val.to_vec());
                        } else {
                            op = Some(ch);
                            attr_name = Some(val.to_vec());
                        }
                        break;
                    }
                    other => {
                        let mut err = Vec::new();
                        push_bytes!(err, prog, b": invalid option -- '", other, b"'\nUnrecognized option: ?\n");
                        return fail_usage(sys, &err);
                    }
                }
                pos += 1;
            }
        } else {
            operands.push(arg);
        }
        i += 1;
    }

    if op.is_none() || operands.len() != 1 {
        let m: &[u8] = if operands.len() != 1 {
            b"A filename to operate on is required\n"
        } else {
            b"At least one of -s, -g, -r, or -l is required\n"
        };
        return fail_usage(sys, m);
    }

    let filename = operands[0];
    pin_attrs!(sys, &operands, if matches!(op, Some(b's' | b'r')) { AttrOp::Xattr } else { AttrOp::Read }, false, follow, false);

    let short = attr_name.unwrap_or_default();
    let mut full = Vec::with_capacity(ns_prefix.len() + short.len());
    push_bytes!(full, ns_prefix, &short);
    let fname_s = String::from_utf8_lossy(filename);
    let short_s = String::from_utf8_lossy(&short);

    match op.unwrap() {
        b's' => {
            let val = match attr_val {
                Some(v) => v,
                None => read_meta_stdin!(sys),
            };
            if let Err(e) = sys.xattr_set(filename, &full, &val, 0, follow) {
                emit_errno_msg(sys, b"attr_set", e);
                emit_stderr(sys, format!("Could not set \"{short_s}\" for {fname_s}\n").as_bytes());
                return 1;
            }
            if verbose {
                let mut out = format!("Attribute \"{short_s}\" set to a {} byte value for {fname_s}:\n", val.len()).into_bytes();
                push_bytes!(out, &val, b'\n');
                return emit_out(sys, prog, &out);
            }
            0
        }
        b'g' => match sys.xattr_get(filename, &full, follow) {
            Ok(val) => {
                let mut out = Vec::new();
                if verbose {
                    out.extend_from_slice(format!("Attribute \"{short_s}\" had a {} byte value for {fname_s}:\n", val.len()).as_bytes());
                }
                out.extend_from_slice(&val);
                if verbose {
                    out.push(b'\n');
                }
                emit_out(sys, prog, &out)
            }
            Err(e) => {
                emit_errno_msg(sys, b"attr_get", e);
                emit_stderr(sys, format!("Could not get \"{short_s}\" for {fname_s}\n").as_bytes());
                1
            }
        },
        b'r' => {
            if let Err(e) = sys.xattr_remove(filename, &full, follow) {
                emit_errno_msg(sys, b"attr_remove", e);
                emit_stderr(sys, format!("Could not remove \"{short_s}\" for {fname_s}\n").as_bytes());
                return 1;
            }
            0
        }
        b'l' => {
            let names = match sys.xattr_list(filename, follow) {
                Ok(n) => n,
                Err(e) => {
                    emit_errno_msg(sys, b"attr_list", e);
                    emit_stderr(sys, format!("Could not list \"{fname_s}\"\n").as_bytes());
                    return 1;
                }
            };
            let mut out = Vec::new();
            for full_name in names {
                let Some(s) = full_name.strip_prefix(ns_prefix) else { continue };
                if verbose {
                    let len = sys.xattr_get(filename, &full_name, follow).map_or(0, |v| v.len());
                    out.extend_from_slice(format!("Attribute \"{}\" has a {len} byte value for {fname_s}\n", String::from_utf8_lossy(s)).as_bytes());
                } else {
                    push_bytes!(out, s, b'\n');
                }
            }
            emit_out(sys, prog, &out)
        }
        _ => 1,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AttrEncoding {
    Auto,
    Text,
    Hex,
    Base64,
}

fn encode_attr_val(val: &[u8], enc: AttrEncoding) -> Vec<u8> {
    let chosen = match enc {
        AttrEncoding::Auto if val.iter().all(|&b| matches!(b, b'\t' | b'\n' | b'\r' | 0x20..=0x7e)) => AttrEncoding::Text,
        AttrEncoding::Auto => AttrEncoding::Base64,
        other => other,
    };
    match chosen {
        AttrEncoding::Text | AttrEncoding::Auto => quote_attr_text(val),
        AttrEncoding::Hex => encode_hex_prefixed(val),
        AttrEncoding::Base64 => encode_base64_prefixed(val),
    }
}

pub fn run_getfattr(program_name: &[u8], args: &[&[u8]], sys: &mut Sys) -> i32 {
    let prog = short_program_name(program_name);
    let parsed = match parse_getopt_long(prog, args, &GETFATTR_SPECS, GetoptMode::Permute, is_posixly_correct(sys), current_locale(sys)) {
        Ok(p) => p,
        Err(e) => {
            emit_stderr(sys, &e.stderr);
            return 2;
        }
    };

    let mut opt_name: Option<Vec<u8>> = None;
    let (mut opt_dump, mut only_values, mut one_fs, mut abs_names, mut recursive, mut walk_follow) =
        (false, false, false, false, false, false);
    let mut opt_enc = AttrEncoding::Auto;
    let mut opt_pattern: Vec<u8> = b"^user\\.".to_vec();
    let mut follow: Option<bool> = None;

    for ev in parsed.events {
        match ev {
            OptEvent::Help => return emit_out(sys, prog, GETFATTR_HELP),
            OptEvent::Version => return emit_out(sys, prog, b"getfattr 2.6.0\n"),
            OptEvent::Option { val, arg } => match val {
                110 => opt_name = Some(arg.unwrap_or(b"").to_vec()),
                100 => opt_dump = true,
                101 => {
                    let s = arg.unwrap_or(b"");
                    opt_enc = match s {
                        b"text" => AttrEncoding::Text,
                        b"hex" => AttrEncoding::Hex,
                        b"base64" => AttrEncoding::Base64,
                        _ => {
                            emit_stderr(sys, format!("{}: invalid encoding '{}'\n", String::from_utf8_lossy(prog), String::from_utf8_lossy(s)).as_bytes());
                            return 2;
                        }
                    };
                }
                109 => opt_pattern = arg.unwrap_or(b"-").to_vec(),
                256 => only_values = true,
                104 => follow = Some(false),
                257 => one_fs = true,
                258 => abs_names = true,
                82 => recursive = true,
                76 => (follow, walk_follow) = (Some(true), true),
                80 => (follow, walk_follow) = (Some(false), false),
                _ => {}
            },
        }
    }

    if parsed.operands.is_empty() {
        let p = String::from_utf8_lossy(prog);
        emit_stderr(sys, format!("Usage: {p} [-hRLP] [-n name|-d] [-e en] [-m pattern] path...\nTry `{p} --help' for more information.\n").as_bytes());
        return 2;
    }

    let matcher = if opt_pattern == b"-" {
        None
    } else {
        let Ok(re) = compile_regex(&opt_pattern, RegexSyntax::PosixExtended) else {
            emit_stderr(sys, format!("{}: Invalid regular expression\n", String::from_utf8_lossy(prog)).as_bytes());
            return 2;
        };
        Some(re)
    };

    let stat_follow = follow.unwrap_or(true);
    let eff_follow = if recursive { walk_follow } else { stat_follow };
    let (mut had_err, mut warned_abs) = (false, false);
    let mut out = Vec::new();

    pin_attrs!(sys, &parsed.operands, AttrOp::Read, recursive, eff_follow, walk_follow);
    for root in parsed.operands {
        let mut paths = Vec::new();
        let root_dev = sys.attr_stat(root, stat_follow).ok().map(|s| s.st_dev);
        had_err |= !attr_walk(sys, prog, root, recursive, eff_follow, root_dev.filter(|_| one_fs), &mut paths);
        for p in paths {
            let disp = strip_abs_display(prog, &p, abs_names, &mut warned_abs, sys);
            let mut header_printed = false;
            let print_one = |out_buf: &mut Vec<u8>, hdr: &mut bool, name: &[u8], val: Option<&[u8]>, force_eq: bool| {
                if only_values {
                    if let Some(v) = val {
                        out_buf.extend_from_slice(v);
                    }
                    return;
                }
                if !*hdr {
                    push_bytes!(out_buf, b"# file: ", &xquote_path(disp, b"\n\r"), b'\n');
                    *hdr = true;
                }
                out_buf.extend_from_slice(&xquote_path(name, b"=\n\r"));
                if let Some(v) = val && (!v.is_empty() || force_eq) {
                    push_bytes!(out_buf, b'=', &encode_attr_val(v, opt_enc));
                }
                out_buf.push(b'\n');
            };

            if let Some(ref name) = opt_name {
                match sys.xattr_get(&p, name, eff_follow) {
                    Ok(val) => print_one(&mut out, &mut header_printed, name, Some(&val), true),
                    Err(e) => {
                        had_err = true;
                        let mut msg = Vec::new();
                        push_bytes!(msg, &xquote_path(&p, b"\n\r"), b": ", &xquote_path(name, b"\n\r"), b": ");
                        if e == 61 { msg.extend_from_slice(b"No such attribute"); } else { append_strerror(&mut msg, e); }
                        msg.push(b'\n');
                        emit_stderr(sys, &msg);
                    }
                }
            } else {
                match sys.xattr_list(&p, eff_follow) {
                    Ok(mut names) => {
                        names.sort();
                        for name in names {
                            if matcher.as_ref().is_some_and(|re| !re.has_match(&name)) {
                                continue;
                            }
                            if opt_dump {
                                match sys.xattr_get(&p, &name, eff_follow) {
                                    Ok(val) => print_one(&mut out, &mut header_printed, &name, Some(&val), false),
                                    Err(e) => {
                                        had_err = true;
                                        emit_path_errno(sys, prog, &xquote_path(disp, b"\n\r"), e);
                                    }
                                }
                            } else {
                                print_one(&mut out, &mut header_printed, &name, None, false);
                            }
                        }
                    }
                    Err(e) => {
                        had_err = true;
                        emit_path_errno(sys, prog, &xquote_path(disp, b"\n\r"), e);
                    }
                }
            }

            if header_printed && !only_values {
                out.push(b'\n');
            }
        }
    }

    if !out.is_empty() && write_stdout_checked(sys, prog, &out, 1).is_err() {
        return 1;
    }
    i32::from(had_err)
}

pub fn run_setfattr(program_name: &[u8], args: &[&[u8]], sys: &mut Sys) -> i32 {
    let prog = short_program_name(program_name);
    let parsed = match parse_getopt_long(prog, args, &SETFATTR_SPECS, GetoptMode::Permute, is_posixly_correct(sys), current_locale(sys)) {
        Ok(p) => p,
        Err(e) => {
            emit_stderr(sys, &e.stderr);
            return 2;
        }
    };

    let (mut set_name, mut rem_name, mut val_raw, mut restore_file) = (None, None, None, None);
    let (mut follow, mut raw_mode) = (true, false);

    for ev in parsed.events {
        match ev {
            OptEvent::Help => return emit_out(sys, prog, SETFATTR_HELP),
            OptEvent::Version => return emit_out(sys, prog, b"setfattr 2.6.0\n"),
            OptEvent::Option { val, arg } => match val {
                110 => set_name = Some(arg.unwrap_or(b"").to_vec()),
                120 => rem_name = Some(arg.unwrap_or(b"").to_vec()),
                118 => val_raw = Some(arg.unwrap_or(b"").to_vec()),
                104 | 80 => follow = false,
                256 => restore_file = Some(arg.unwrap_or(b"").to_vec()),
                257 => raw_mode = true,
                _ => {}
            },
        }
    }

    if restore_file.is_some() {
        emit_stderr(sys, b"setfattr: restore requires a confined manifest target\n");
        return 1;
    }
    if (set_name.is_none() && rem_name.is_none()) || parsed.operands.is_empty() {
        let p = String::from_utf8_lossy(prog);
        emit_stderr(sys, format!("Usage: {p} {{-n name}} [-v value] [-h] file...\n       {p} {{-x name}} [-h] file...\nTry `{p} --help' for more information.\n").as_bytes());
        return 2;
    }

    let mut had_err = false;
    pin_attrs!(sys, &parsed.operands, AttrOp::Xattr, false, follow, false);
    if let Some(name) = rem_name {
        let name = unquote_attr_text(&name);
        for f in parsed.operands {
            if let Err(e) = sys.xattr_remove(f, &name, follow) {
                had_err = true;
                emit_path_errno(sys, prog, f, e);
            }
        }
    } else if let Some(name) = set_name {
        let name = unquote_attr_text(&name);
        let decoded = match val_raw {
            None => Vec::new(),
            Some(v) if raw_mode => v,
            Some(v) => match decode_setfattr_value(&v) {
                Ok(d) => d,
                Err(()) => {
                    emit_stderr(sys, format!("{}: {}: Invalid argument\n", String::from_utf8_lossy(prog), String::from_utf8_lossy(&v)).as_bytes());
                    return 1;
                }
            },
        };
        for f in parsed.operands {
            if let Err(e) = sys.xattr_set(f, &name, &decoded, 0, follow) {
                had_err = true;
                emit_path_errno(sys, prog, f, e);
            }
        }
    }
    i32::from(had_err)
}
