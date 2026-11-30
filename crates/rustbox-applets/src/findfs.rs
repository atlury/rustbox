// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    format_ul_try_help, format_ul_version, format_ul_warnx, ul_hex_enc_nibble,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const FINDFS_SUCCESS: i32 = 0;
const FINDFS_NOT_FOUND: i32 = 1;
const FINDFS_USAGE_ERROR: i32 = 2;
const S_IFMT: u32 = 0o170000;
const S_IFBLK: u32 = 0o060000;

const SPECS: [OptSpec<'static>; 2] = [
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
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let short = short_program_name(program_name);
    let mut out = Vec::new();
    out.extend_from_slice(b"\nUsage:\n ");
    out.extend_from_slice(short);
    out.extend_from_slice(
        b" [options] {LABEL,UUID,PARTUUID,PARTLABEL}=<value>\n\nFind a filesystem by label or UUID.\n\nOptions:\n -h, --help     display this help\n -V, --version  display version\n\nFor more details see findfs(8).\n",
    );
    out
}

fn udev_encode_value(val: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(val.len());
    for &b in val {
        if b.is_ascii_alphanumeric() || matches!(b, b'#' | b'+' | b'-' | b'.' | b':' | b'=' | b'@' | b'_') {
            out.push(b);
        } else {
            out.extend_from_slice(b"\\x");
            out.push(ul_hex_enc_nibble(b >> 4));
            out.push(ul_hex_enc_nibble(b));
        }
    }
    out
}

fn normalize_abs_path(path: &[u8]) -> Vec<u8> {
    let mut parts: Vec<&[u8]> = Vec::new();
    for seg in path.split(|&b| b == b'/') {
        if seg.is_empty() || seg == b"." {
            continue;
        }
        if seg == b".." {
            parts.pop();
        } else {
            parts.push(seg);
        }
    }
    if parts.is_empty() {
        return b"/".to_vec();
    }
    let mut out = Vec::with_capacity(path.len());
    for part in parts {
        out.push(b'/');
        out.extend_from_slice(part);
    }
    out
}

fn resolve_udev_symlink(dir: &[u8], name: &[u8], sys: &dyn Sys) -> Option<Vec<u8>> {
    let encoded = udev_encode_value(name);
    for candidate in [&encoded[..], name] {
        let mut path = Vec::with_capacity(dir.len() + 1 + candidate.len());
        path.extend_from_slice(dir);
        path.push(b'/');
        path.extend_from_slice(candidate);
        if let Ok(st) = sys.stat(&path, true) {
            if (st.mode & S_IFMT) == S_IFBLK {
                if let Ok(target) = sys.readlink(&path) {
                    if target.starts_with(b"/") {
                        return Some(normalize_abs_path(&target));
                    }
                    let mut joined = dir.to_vec();
                    joined.push(b'/');
                    joined.extend_from_slice(&target);
                    return Some(normalize_abs_path(&joined));
                }
                return Some(path);
            }
        }
    }
    None
}

fn evaluate_tag(token: &[u8], sys: &dyn Sys) -> Option<Vec<u8>> {
    let Some(eq) = token.iter().position(|&b| b == b'=') else {
        return Some(token.to_vec());
    };
    let name = &token[..eq];
    let mut val = &token[eq + 1..];
    if val.len() >= 2 && ((val[0] == b'"' && val[val.len() - 1] == b'"') || (val[0] == b'\'' && val[val.len() - 1] == b'\'')) {
        val = &val[1..val.len() - 1];
    }
    if val.is_empty() {
        return None;
    }
    let dir: &[u8] = match name {
        b"LABEL" => b"/dev/disk/by-label",
        b"UUID" => b"/dev/disk/by-uuid",
        b"PARTUUID" => b"/dev/disk/by-partuuid",
        b"PARTLABEL" => b"/dev/disk/by-partlabel",
        b"ID" => b"/dev/disk/by-id",
        _ => return None,
    };
    resolve_udev_symlink(dir, val, sys)
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if args.len() != 1 {
        emit_stderr(sys, &format_ul_warnx(program_name, b"bad usage"));
        emit_stderr(sys, &format_ul_try_help(program_name));
        return FINDFS_USAGE_ERROR;
    }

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
            return FINDFS_USAGE_ERROR;
        }
    };

    for ev in &parsed.events {
        match *ev {
            OptEvent::Help => {
                let text = help_text(program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => FINDFS_SUCCESS,
                    Err(code) => code,
                };
            }
            OptEvent::Version => {
                let text = format_ul_version(program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => FINDFS_SUCCESS,
                    Err(code) => code,
                };
            }
            OptEvent::Option { val, .. } if val == b'h' as i32 => {
                let text = help_text(program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => FINDFS_SUCCESS,
                    Err(code) => code,
                };
            }
            OptEvent::Option { val, .. } if val == b'V' as i32 => {
                let text = format_ul_version(program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => FINDFS_SUCCESS,
                    Err(code) => code,
                };
            }
            OptEvent::Option { .. } => {}
        }
    }

    let target = parsed.operands.first().copied().unwrap_or(args[0]);
    let Some(mut dev) = evaluate_tag(target, sys) else {
        let mut msg = Vec::with_capacity(target.len() + 24);
        msg.extend_from_slice(b"unable to resolve '");
        msg.extend_from_slice(target);
        msg.push(b'\'');
        emit_stderr(sys, &format_ul_warnx(program_name, &msg));
        return FINDFS_NOT_FOUND;
    };
    dev.push(b'\n');
    match write_stdout_checked(sys, program_name, &dev, 1) {
        Ok(()) => FINDFS_SUCCESS,
        Err(code) => code,
    }
}
