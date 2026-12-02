// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::acl_xattr::{
    decode_setfattr_value, encode_base64_prefixed, encode_hex_prefixed, quote_attr_text,
    unquote_attr_text, xquote_path,
};
use rustbox_core::diag::{append_strerror, short_program_name};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::regex_bre::{RegexSyntax, compile_regex};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const ATTR_USAGE: &[u8] = b"\
Usage: attr [-LRSq] -s attrname [-V attrvalue] pathname  # set value
       attr [-LRSq] -g attrname pathname                 # get value
       attr [-LRSq] -r attrname pathname                 # remove attr
       attr [-LRq]  -l pathname                          # list attrs 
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
       setfattr [-hP] --restore=file
  -n, --name=name         set the value of the named extended attribute
  -x, --remove=name       remove the named extended attribute
  -v, --value=value       use value as the attribute value
  -h, --no-dereference    do not dereference symbolic links
  -P, --physical          do not traverse symbolic links during a restore
      --restore=file      restore extended attributes
      --raw               attribute value is not encoded
      --version           print version and exit
      --help              this help text\n";

const GETFATTR_SPECS: [OptSpec<'static>; 13] = [
    OptSpec { long: "name", short: Some(b'n'), arg_kind: OptArgKind::Required, val: b'n' as i32 },
    OptSpec { long: "dump", short: Some(b'd'), arg_kind: OptArgKind::None, val: b'd' as i32 },
    OptSpec { long: "encoding", short: Some(b'e'), arg_kind: OptArgKind::Required, val: b'e' as i32 },
    OptSpec { long: "match", short: Some(b'm'), arg_kind: OptArgKind::Required, val: b'm' as i32 },
    OptSpec { long: "only-values", short: None, arg_kind: OptArgKind::None, val: 256 },
    OptSpec { long: "no-dereference", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
    OptSpec { long: "one-file-system", short: None, arg_kind: OptArgKind::None, val: 257 },
    OptSpec { long: "absolute-names", short: None, arg_kind: OptArgKind::None, val: 258 },
    OptSpec { long: "recursive", short: Some(b'R'), arg_kind: OptArgKind::None, val: b'R' as i32 },
    OptSpec { long: "logical", short: Some(b'L'), arg_kind: OptArgKind::None, val: b'L' as i32 },
    OptSpec { long: "physical", short: Some(b'P'), arg_kind: OptArgKind::None, val: b'P' as i32 },
    OptSpec { long: "", short: Some(b'V'), arg_kind: OptArgKind::None, val: b'V' as i32 },
    OptSpec { long: "", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'v' as i32 },
];

const SETFATTR_SPECS: [OptSpec<'static>; 7] = [
    OptSpec { long: "name", short: Some(b'n'), arg_kind: OptArgKind::Required, val: b'n' as i32 },
    OptSpec { long: "remove", short: Some(b'x'), arg_kind: OptArgKind::Required, val: b'x' as i32 },
    OptSpec { long: "value", short: Some(b'v'), arg_kind: OptArgKind::Required, val: b'v' as i32 },
    OptSpec { long: "no-dereference", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
    OptSpec { long: "physical", short: Some(b'P'), arg_kind: OptArgKind::None, val: b'P' as i32 },
    OptSpec { long: "restore", short: None, arg_kind: OptArgKind::Required, val: 256 },
    OptSpec { long: "raw", short: None, arg_kind: OptArgKind::None, val: 257 },
];

fn read_all_stdin(sys: &mut dyn Sys) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    while let Ok(n) = sys.read_stdin(&mut buf) {
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    out
}

fn emit_out(sys: &mut dyn Sys, prog: &[u8], data: &[u8]) -> i32 {
    match write_stdout_checked(sys, prog, data, 1) {
        Ok(()) => 0,
        Err(c) => c,
    }
}

fn emit_errno_msg(sys: &mut dyn Sys, prefix: &[u8], errno: i32) {
    let mut msg = Vec::new();
    msg.extend_from_slice(prefix);
    msg.extend_from_slice(b": ");
    append_strerror(&mut msg, errno);
    msg.push(b'\n');
    emit_stderr(sys, &msg);
}

pub fn run_attr(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let prog = short_program_name(program_name);
    let mut op: Option<u8> = None;
    let mut attr_name: Option<Vec<u8>> = None;
    let mut attr_val: Option<Vec<u8>> = None;
    let mut follow = false;
    let mut verbose = true;
    let mut ns_prefix: &[u8] = b"user.";
    let mut operands: Vec<&[u8]> = Vec::new();
    let mut stop_opts = false;
    let mut i = 0usize;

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
                    b'l' => {
                        if op.is_some() {
                            emit_stderr(sys, b"Only one of -s, -g, -r, or -l allowed\n");
                            emit_stderr(sys, ATTR_USAGE);
                            return 1;
                        }
                        op = Some(b'l');
                    }
                    b's' | b'g' | b'r' | b'V' => {
                        if ch != b'V' && op.is_some() {
                            emit_stderr(sys, b"Only one of -s, -g, -r, or -l allowed\n");
                            emit_stderr(sys, ATTR_USAGE);
                            return 1;
                        }
                        let val = if pos + 1 < arg.len() {
                            &arg[pos + 1..]
                        } else if i + 1 < args.len() {
                            i += 1;
                            args[i]
                        } else {
                            let mut err = Vec::new();
                            err.extend_from_slice(prog);
                            err.extend_from_slice(b": option requires an argument -- '");
                            err.push(ch);
                            err.extend_from_slice(b"'\nUnrecognized option: ?\n");
                            emit_stderr(sys, &err);
                            emit_stderr(sys, ATTR_USAGE);
                            return 1;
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
                        err.extend_from_slice(prog);
                        err.extend_from_slice(b": invalid option -- '");
                        err.push(other);
                        err.extend_from_slice(b"'\nUnrecognized option: ?\n");
                        emit_stderr(sys, &err);
                        emit_stderr(sys, ATTR_USAGE);
                        return 1;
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
        if operands.len() != 1 {
            emit_stderr(sys, b"A filename to operate on is required\n");
        } else {
            emit_stderr(sys, b"At least one of -s, -g, -r, or -l is required\n");
        }
        emit_stderr(sys, ATTR_USAGE);
        return 1;
    }

    let filename = operands[0];
    let make_full = |short: &[u8]| -> Vec<u8> {
        let mut full = Vec::with_capacity(ns_prefix.len() + short.len());
        full.extend_from_slice(ns_prefix);
        full.extend_from_slice(short);
        full
    };

    match op.unwrap() {
        b's' => {
            let short = attr_name.unwrap_or_default();
            let full = make_full(&short);
            let val = match attr_val {
                Some(v) => v,
                None => read_all_stdin(sys),
            };
            if let Err(e) = sys.xattr_set(filename, &full, &val, 0, follow) {
                emit_errno_msg(sys, b"attr_set", e);
                let msg = format!(
                    "Could not set \"{}\" for {}\n",
                    String::from_utf8_lossy(&short),
                    String::from_utf8_lossy(filename)
                );
                emit_stderr(sys, msg.as_bytes());
                return 1;
            }
            if verbose {
                let mut out = format!(
                    "Attribute \"{}\" set to a {} byte value for {}:\n",
                    String::from_utf8_lossy(&short),
                    val.len(),
                    String::from_utf8_lossy(filename)
                )
                .into_bytes();
                out.extend_from_slice(&val);
                out.push(b'\n');
                return emit_out(sys, prog, &out);
            }
            0
        }
        b'g' => {
            let short = attr_name.unwrap_or_default();
            let full = make_full(&short);
            match sys.xattr_get(filename, &full, follow) {
                Ok(val) => {
                    let mut out = Vec::new();
                    if verbose {
                        out.extend_from_slice(
                            format!(
                                "Attribute \"{}\" had a {} byte value for {}:\n",
                                String::from_utf8_lossy(&short),
                                val.len(),
                                String::from_utf8_lossy(filename)
                            )
                            .as_bytes(),
                        );
                    }
                    out.extend_from_slice(&val);
                    if verbose {
                        out.push(b'\n');
                    }
                    emit_out(sys, prog, &out)
                }
                Err(e) => {
                    emit_errno_msg(sys, b"attr_get", e);
                    let msg = format!(
                        "Could not get \"{}\" for {}\n",
                        String::from_utf8_lossy(&short),
                        String::from_utf8_lossy(filename)
                    );
                    emit_stderr(sys, msg.as_bytes());
                    1
                }
            }
        }
        b'r' => {
            let short = attr_name.unwrap_or_default();
            let full = make_full(&short);
            if let Err(e) = sys.xattr_remove(filename, &full, follow) {
                emit_errno_msg(sys, b"attr_remove", e);
                let msg = format!(
                    "Could not remove \"{}\" for {}\n",
                    String::from_utf8_lossy(&short),
                    String::from_utf8_lossy(filename)
                );
                emit_stderr(sys, msg.as_bytes());
                return 1;
            }
            0
        }
        b'l' => {
            let names = match sys.xattr_list(filename, follow) {
                Ok(n) => n,
                Err(e) => {
                    emit_errno_msg(sys, b"attr_list", e);
                    let msg = format!(
                        "Could not list \"{}\"\n",
                        String::from_utf8_lossy(filename)
                    );
                    emit_stderr(sys, msg.as_bytes());
                    return 1;
                }
            };
            let mut out = Vec::new();
            for full in names {
                let Some(short) = full.strip_prefix(ns_prefix) else {
                    continue;
                };
                if verbose {
                    let len = sys
                        .xattr_get(filename, &full, follow)
                        .map_or(0, |v| v.len());
                    out.extend_from_slice(
                        format!(
                            "Attribute \"{}\" has a {} byte value for {}\n",
                            String::from_utf8_lossy(short),
                            len,
                            String::from_utf8_lossy(filename)
                        )
                        .as_bytes(),
                    );
                } else {
                    out.extend_from_slice(short);
                    out.push(b'\n');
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
        AttrEncoding::Auto => {
            let printable = val.iter().all(|&b| {
                b == b'\t' || b == b'\n' || b == b'\r' || (0x20..=0x7e).contains(&b)
            });
            if printable {
                AttrEncoding::Text
            } else {
                AttrEncoding::Base64
            }
        }
        other => other,
    };
    match chosen {
        AttrEncoding::Text | AttrEncoding::Auto => quote_attr_text(val),
        AttrEncoding::Hex => encode_hex_prefixed(val),
        AttrEncoding::Base64 => encode_base64_prefixed(val),
    }
}

fn collect_walk_paths(
    sys: &dyn Sys,
    path: &[u8],
    recursive: bool,
    follow: bool,
    one_fs: bool,
    root_dev: Option<u64>,
    out: &mut Vec<Vec<u8>>,
) -> bool {
    let st = match sys.stat(path, follow) {
        Ok(s) => s,
        Err(_) => {
            out.push(path.to_vec());
            return false;
        }
    };
    if one_fs && root_dev.is_some_and(|d| d != st.dev) {
        return true;
    }
    out.push(path.to_vec());
    if recursive && (st.mode & 0o170000) == 0o040000 {
        if let Ok(mut entries) = sys.read_dir(path) {
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            for (name, _) in entries {
                if name == b"." || name == b".." {
                    continue;
                }
                let mut child = Vec::with_capacity(path.len() + 1 + name.len());
                child.extend_from_slice(path);
                if !path.ends_with(b"/") {
                    child.push(b'/');
                }
                child.extend_from_slice(&name);
                collect_walk_paths(
                    sys,
                    &child,
                    true,
                    follow,
                    one_fs,
                    root_dev.or(Some(st.dev)),
                    out,
                );
            }
        }
    }
    true
}

pub fn run_getfattr(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let prog = short_program_name(program_name);
    let parsed = match parse_getopt_long(
        prog,
        args,
        &GETFATTR_SPECS,
        GetoptMode::Permute,
        is_posixly_correct(sys),
        current_locale(sys),
    ) {
        Ok(p) => p,
        Err(e) => {
            emit_stderr(sys, &e.stderr);
            return 2;
        }
    };

    let mut opt_name: Option<Vec<u8>> = None;
    let mut opt_dump = false;
    let mut opt_enc = AttrEncoding::Auto;
    let mut opt_pattern: Vec<u8> = b"^user\\.".to_vec();
    let mut only_values = false;
    let mut follow: Option<bool> = None;
    let mut one_fs = false;
    let mut abs_names = false;
    let mut recursive = false;
    let mut walk_follow = false;

    for ev in parsed.events {
        match ev {
            OptEvent::Help => return emit_out(sys, prog, GETFATTR_HELP),
            OptEvent::Version => return emit_out(sys, prog, b"getfattr 2.6.0\n"),
            OptEvent::Option { val, arg } => match val {
                110 => opt_name = Some(arg.unwrap_or(b"").to_vec()),
                100 => opt_dump = true,
                101 => {
                    let s = arg.unwrap_or(b"");
                    opt_enc = if s == b"text" {
                        AttrEncoding::Text
                    } else if s == b"hex" {
                        AttrEncoding::Hex
                    } else if s == b"base64" {
                        AttrEncoding::Base64
                    } else {
                        let msg = format!(
                            "{}: invalid encoding '{}'\n",
                            String::from_utf8_lossy(prog),
                            String::from_utf8_lossy(s)
                        );
                        emit_stderr(sys, msg.as_bytes());
                        return 2;
                    };
                }
                109 => opt_pattern = arg.unwrap_or(b"-").to_vec(),
                256 => only_values = true,
                104 => follow = Some(false),
                257 => one_fs = true,
                258 => abs_names = true,
                82 => recursive = true,
                76 => {
                    follow = Some(true);
                    walk_follow = true;
                }
                80 => {
                    follow = Some(false);
                    walk_follow = false;
                }
                _ => {}
            },
        }
    }

    if parsed.operands.is_empty() {
        let msg = format!(
            "Usage: {} [-hRLP] [-n name|-d] [-e en] [-m pattern] path...\nTry `{} --help' for more information.\n",
            String::from_utf8_lossy(prog),
            String::from_utf8_lossy(prog)
        );
        emit_stderr(sys, msg.as_bytes());
        return 2;
    }

    let matcher = if opt_pattern == b"-" {
        None
    } else {
        match compile_regex(&opt_pattern, RegexSyntax::PosixExtended) {
            Ok(re) => Some(re),
            Err(_) => {
                let msg = format!(
                    "{}: Invalid regular expression\n",
                    String::from_utf8_lossy(prog)
                );
                emit_stderr(sys, msg.as_bytes());
                return 2;
            }
        }
    };

    let stat_follow = follow.unwrap_or(true);
    let mut had_err = false;
    let mut warned_abs = false;
    let mut out = Vec::new();

    for root in parsed.operands {
        let mut paths = Vec::new();
        let root_dev = sys.stat(root, stat_follow).ok().map(|s| s.dev);
        collect_walk_paths(
            sys,
            root,
            recursive,
            if recursive { walk_follow } else { stat_follow },
            one_fs,
            root_dev,
            &mut paths,
        );
        for p in paths {
            let eff_follow = if recursive { walk_follow } else { stat_follow };
            let mut disp: &[u8] = &p;
            if !abs_names && disp.starts_with(b"/") {
                if !warned_abs {
                    let msg = format!(
                        "{}: Removing leading '/' from absolute path names\n",
                        String::from_utf8_lossy(prog)
                    );
                    emit_stderr(sys, msg.as_bytes());
                    warned_abs = true;
                }
                while let Some(rest) = disp.strip_prefix(b"/") {
                    disp = rest;
                }
            }

            let mut header_printed = false;
            let print_one = |out_buf: &mut Vec<u8>,
                             hdr: &mut bool,
                             name: &[u8],
                             val: &[u8]| {
                if only_values {
                    out_buf.extend_from_slice(val);
                    return;
                }
                if !*hdr {
                    out_buf.extend_from_slice(b"# file: ");
                    out_buf.extend_from_slice(&xquote_path(disp, b"\n\r"));
                    out_buf.push(b'\n');
                    *hdr = true;
                }
                out_buf.extend_from_slice(&xquote_path(name, b"=\n\r"));
                if !val.is_empty() || opt_name.is_some() {
                    if val.is_empty() {
                        out_buf.push(b'\n');
                    } else {
                        out_buf.push(b'=');
                        out_buf.extend_from_slice(&encode_attr_val(val, opt_enc));
                        out_buf.push(b'\n');
                    }
                } else {
                    out_buf.push(b'\n');
                }
            };

            if let Some(ref name) = opt_name {
                match sys.xattr_get(&p, name, eff_follow) {
                    Ok(val) => {
                        if only_values {
                            out.extend_from_slice(&val);
                        } else {
                            out.extend_from_slice(b"# file: ");
                            out.extend_from_slice(&xquote_path(disp, b"\n\r"));
                            out.push(b'\n');
                            header_printed = true;
                            out.extend_from_slice(&xquote_path(name, b"=\n\r"));
                            out.push(b'=');
                            out.extend_from_slice(&encode_attr_val(&val, opt_enc));
                            out.push(b'\n');
                        }
                    }
                    Err(e) => {
                        had_err = true;
                        let mut msg = Vec::new();
                        msg.extend_from_slice(&xquote_path(&p, b"\n\r"));
                        msg.extend_from_slice(b": ");
                        msg.extend_from_slice(&xquote_path(name, b"\n\r"));
                        msg.extend_from_slice(b": ");
                        if e == 61 {
                            msg.extend_from_slice(b"No such attribute");
                        } else {
                            append_strerror(&mut msg, e);
                        }
                        msg.push(b'\n');
                        emit_stderr(sys, &msg);
                    }
                }
            } else {
                match sys.xattr_list(&p, eff_follow) {
                    Ok(mut names) => {
                        names.sort();
                        for name in names {
                            let matched = match &matcher {
                                None => true,
                                Some(re) => re.has_match(&name),
                            };
                            if !matched {
                                continue;
                            }
                            if opt_dump {
                                match sys.xattr_get(&p, &name, eff_follow) {
                                    Ok(val) => {
                                        if only_values {
                                            out.extend_from_slice(&val);
                                        } else {
                                            if !header_printed {
                                                out.extend_from_slice(b"# file: ");
                                                out.extend_from_slice(&xquote_path(disp, b"\n\r"));
                                                out.push(b'\n');
                                                header_printed = true;
                                            }
                                            out.extend_from_slice(&xquote_path(&name, b"=\n\r"));
                                            if !val.is_empty() {
                                                out.push(b'=');
                                                out.extend_from_slice(&encode_attr_val(
                                                    &val, opt_enc,
                                                ));
                                            }
                                            out.push(b'\n');
                                        }
                                    }
                                    Err(e) => {
                                        had_err = true;
                                        let mut msg = Vec::new();
                                        msg.extend_from_slice(prog);
                                        msg.extend_from_slice(b": ");
                                        msg.extend_from_slice(&xquote_path(disp, b"\n\r"));
                                        msg.extend_from_slice(b": ");
                                        append_strerror(&mut msg, e);
                                        msg.push(b'\n');
                                        emit_stderr(sys, &msg);
                                    }
                                }
                            } else {
                                print_one(&mut out, &mut header_printed, &name, b"");
                            }
                        }
                    }
                    Err(e) => {
                        had_err = true;
                        let mut msg = Vec::new();
                        msg.extend_from_slice(prog);
                        msg.extend_from_slice(b": ");
                        msg.extend_from_slice(&xquote_path(disp, b"\n\r"));
                        msg.extend_from_slice(b": ");
                        append_strerror(&mut msg, e);
                        msg.push(b'\n');
                        emit_stderr(sys, &msg);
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
    if had_err { 1 } else { 0 }
}

pub fn run_setfattr(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let prog = short_program_name(program_name);
    let parsed = match parse_getopt_long(
        prog,
        args,
        &SETFATTR_SPECS,
        GetoptMode::Permute,
        is_posixly_correct(sys),
        current_locale(sys),
    ) {
        Ok(p) => p,
        Err(e) => {
            emit_stderr(sys, &e.stderr);
            return 2;
        }
    };

    let mut set_name: Option<Vec<u8>> = None;
    let mut rem_name: Option<Vec<u8>> = None;
    let mut val_raw: Option<Vec<u8>> = None;
    let mut follow = true;
    let mut restore_file: Option<Vec<u8>> = None;
    let mut raw_mode = false;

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

    if let Some(rf) = restore_file {
        let data = if rf == b"-" {
            read_all_stdin(sys)
        } else {
            match sys.read_file(&rf) {
                Ok(d) => d,
                Err(e) => {
                    let mut msg = Vec::new();
                    msg.extend_from_slice(prog);
                    msg.extend_from_slice(b": ");
                    msg.extend_from_slice(&rf);
                    msg.extend_from_slice(b": ");
                    append_strerror(&mut msg, e);
                    msg.push(b'\n');
                    emit_stderr(sys, &msg);
                    return 1;
                }
            }
        };
        let mut cur_file: Option<Vec<u8>> = None;
        let mut had_err = false;
        for line in data.split(|&b| b == b'\n') {
            if let Some(rest) = line.strip_prefix(b"# file: ") {
                let raw_path = rest.strip_suffix(b"\r").unwrap_or(rest);
                cur_file = Some(unquote_attr_text(raw_path));
            } else if line.is_empty() || line.starts_with(b"#") {
                continue;
            } else if let Some(ref target) = cur_file {
                let line = line.strip_suffix(b"\r").unwrap_or(line);
                let (raw_name, decoded_res) = if let Some(eq) = line.iter().position(|&b| b == b'=') {
                    (&line[..eq], decode_setfattr_value(&line[eq + 1..]))
                } else {
                    (line, Ok(Vec::new()))
                };
                let name = unquote_attr_text(raw_name);
                match decoded_res {
                    Ok(decoded) => {
                        if let Err(e) = sys.xattr_set(target, &name, &decoded, 0, follow) {
                            had_err = true;
                            let mut msg = Vec::new();
                            msg.extend_from_slice(prog);
                            msg.extend_from_slice(b": ");
                            msg.extend_from_slice(target);
                            msg.extend_from_slice(b": ");
                            append_strerror(&mut msg, e);
                            msg.push(b'\n');
                            emit_stderr(sys, &msg);
                        }
                    }
                    Err(()) => {
                        had_err = true;
                        emit_stderr(sys, b"bad input encoding\n");
                    }
                }
            }
        }
        return if had_err { 1 } else { 0 };
    }

    if (set_name.is_none() && rem_name.is_none()) || parsed.operands.is_empty() {
        let msg = format!(
            "Usage: {} {{-n name}} [-v value] [-h] file...\n       {} {{-x name}} [-h] file...\n       {} [-hP] --restore=file\nTry `{} --help' for more information.\n",
            String::from_utf8_lossy(prog),
            String::from_utf8_lossy(prog),
            String::from_utf8_lossy(prog),
            String::from_utf8_lossy(prog)
        );
        emit_stderr(sys, msg.as_bytes());
        return 2;
    }

    let mut had_err = false;
    if let Some(name) = rem_name {
        let name = unquote_attr_text(&name);
        for f in parsed.operands {
            if let Err(e) = sys.xattr_remove(f, &name, follow) {
                had_err = true;
                let mut msg = Vec::new();
                msg.extend_from_slice(prog);
                msg.extend_from_slice(b": ");
                msg.extend_from_slice(f);
                msg.extend_from_slice(b": ");
                append_strerror(&mut msg, e);
                msg.push(b'\n');
                emit_stderr(sys, &msg);
            }
        }
    } else if let Some(name) = set_name {
        let name = unquote_attr_text(&name);
        let decoded = match val_raw {
            None => Vec::new(),
            Some(v) => {
                if raw_mode {
                    v
                } else {
                    match decode_setfattr_value(&v) {
                        Ok(d) => d,
                        Err(()) => {
                            let msg = format!(
                                "{}: {}: Invalid argument\n",
                                String::from_utf8_lossy(prog),
                                String::from_utf8_lossy(&v)
                            );
                            emit_stderr(sys, msg.as_bytes());
                            return 1;
                        }
                    }
                }
            }
        };
        for f in parsed.operands {
            if let Err(e) = sys.xattr_set(f, &name, &decoded, 0, follow) {
                had_err = true;
                let mut msg = Vec::new();
                msg.extend_from_slice(prog);
                msg.extend_from_slice(b": ");
                msg.extend_from_slice(f);
                msg.extend_from_slice(b": ");
                append_strerror(&mut msg, e);
                msg.push(b'\n');
                emit_stderr(sys, &msg);
            }
        }
    }
    if had_err { 1 } else { 0 }
}
