// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    format_ul_try_help, format_ul_version, format_ul_warn, format_ul_warnx, uuid_unparse_lower,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const SWAPOFF_EX_OK: i32 = 0;
const SWAPOFF_EX_ENOMEM: i32 = 2;
const SWAPOFF_EX_FAILURE: i32 = 4;
const SWAPOFF_EX_USAGE: i32 = 16;
const SWAPOFF_EX_ALLERR: i32 = 32;
const SWAPOFF_EX_SOMEOK: i32 = 64;

const SPECS: [OptSpec<'static>; 6] = [
    OptSpec {
        long: "all",
        short: Some(b'a'),
        arg_kind: OptArgKind::None,
        val: b'a' as i32,
    },
    OptSpec {
        long: "help",
        short: Some(b'h'),
        arg_kind: OptArgKind::None,
        val: b'h' as i32,
    },
    OptSpec {
        long: "verbose",
        short: Some(b'v'),
        arg_kind: OptArgKind::None,
        val: b'v' as i32,
    },
    OptSpec {
        long: "version",
        short: Some(b'V'),
        arg_kind: OptArgKind::None,
        val: b'V' as i32,
    },
    OptSpec {
        long: "",
        short: Some(b'L'),
        arg_kind: OptArgKind::Required,
        val: b'L' as i32,
    },
    OptSpec {
        long: "",
        short: Some(b'U'),
        arg_kind: OptArgKind::Required,
        val: b'U' as i32,
    },
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let short = short_program_name(program_name);
    let mut out = Vec::new();
    out.extend_from_slice(b"\nUsage:\n ");
    out.extend_from_slice(short);
    out.extend_from_slice(
        b" [options] [<spec>]\n\nDisable devices and files for paging and swapping.\n\nOptions:\n -a, --all              disable all swaps from /proc/swaps\n -v, --verbose          verbose mode\n\n -h, --help             display this help\n -V, --version          display version\n\nThe <spec> parameter:\n -L <label>             LABEL of device to be used\n -U <uuid>              UUID of device to be used\n LABEL=<label>          LABEL of device to be used\n UUID=<uuid>            UUID of device to be used\n <device>               name of device to be used\n <file>                 name of file to be used\n\nFor more details see swapoff(8).\n",
    );
    out
}

fn unescape_proc_field(field: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(field.len());
    let mut i = 0usize;
    while i < field.len() {
        if field[i] == b'\\'
            && i + 3 < field.len()
            && (b'0'..=b'3').contains(&field[i + 1])
            && (b'0'..=b'7').contains(&field[i + 2])
            && (b'0'..=b'7').contains(&field[i + 3])
        {
            let v = ((field[i + 1] - b'0') << 6)
                | ((field[i + 2] - b'0') << 3)
                | (field[i + 3] - b'0');
            out.push(v);
            i += 4;
        } else {
            out.push(field[i]);
            i += 1;
        }
    }
    out
}

fn parse_proc_swaps(sys: &dyn Sys) -> Vec<(Vec<u8>, Vec<u8>)> {
    let Ok(bytes) = sys.read_file(b"/proc/swaps") else {
        return Vec::new();
    };
    let mut entries = Vec::new();
    for (idx, line) in bytes.split(|&b| b == b'\n').enumerate() {
        if idx == 0 || line.is_empty() {
            continue;
        }
        let mut fields = line
            .split(|&b| b == b' ' || b == b'\t')
            .filter(|s| !s.is_empty());
        let Some(src) = fields.next() else {
            continue;
        };
        let Some(typ) = fields.next() else {
            continue;
        };
        entries.push((unescape_proc_field(src), typ.to_vec()));
    }
    entries
}

fn parse_fstab_swaps(sys: &dyn Sys) -> Vec<Vec<u8>> {
    let Ok(bytes) = sys.read_file(b"/etc/fstab") else {
        return Vec::new();
    };
    let mut entries = Vec::new();
    for line in bytes.split(|&b| b == b'\n') {
        let mut s = line;
        while let Some(&b) = s.first() {
            if b == b' ' || b == b'\t' {
                s = &s[1..];
            } else {
                break;
            }
        }
        if s.is_empty() || s[0] == b'#' {
            continue;
        }
        let fields: Vec<&[u8]> = s
            .split(|&b| b == b' ' || b == b'\t')
            .filter(|f| !f.is_empty())
            .collect();
        if fields.len() >= 3 && fields[2] == b"swap" {
            entries.push(unescape_proc_field(fields[0]));
        }
    }
    entries
}

fn probe_swapfile_tag(path: &[u8], is_uuid: bool, expected: &[u8], sys: &mut dyn Sys) -> bool {
    let Ok(fd) = sys.open_file_read(path) else {
        return false;
    };
    let mut matched_v1 = false;
    let mut sig = [0u8; 10];
    for pagesize in [4096i64, 8192, 16384, 32768, 65536] {
        if let Ok(10) = sys.pread_fd(fd, &mut sig, pagesize - 10) {
            if &sig == b"SWAPSPACE2" {
                matched_v1 = true;
                break;
            }
        }
    }
    if !matched_v1 {
        let _ = sys.close_fd(fd);
        return false;
    }
    let ok = if is_uuid {
        let mut uu = [0u8; 16];
        if let Ok(16) = sys.pread_fd(fd, &mut uu, 1024 + 12) {
            let rendered = uuid_unparse_lower(&uu);
            rendered.eq_ignore_ascii_case(expected)
        } else {
            false
        }
    } else {
        let mut lbl = [0u8; 16];
        if let Ok(16) = sys.pread_fd(fd, &mut lbl, 1024 + 28) {
            let len = lbl.iter().position(|&b| b == 0).unwrap_or(16);
            &lbl[..len] == expected
        } else {
            false
        }
    };
    let _ = sys.close_fd(fd);
    ok
}

fn resolve_tag(
    is_uuid: bool,
    value: &[u8],
    swaps: &[(Vec<u8>, Vec<u8>)],
    sys: &mut dyn Sys,
) -> Option<Vec<u8>> {
    let mut dev_path = if is_uuid {
        b"/dev/disk/by-uuid/".to_vec()
    } else {
        b"/dev/disk/by-label/".to_vec()
    };
    for &b in value {
        if b == b'/' {
            dev_path.extend_from_slice(b"\\x2f");
        } else {
            dev_path.push(b);
        }
    }
    if sys.stat(&dev_path, true).is_ok() {
        return Some(dev_path);
    }
    for (src, typ) in swaps.iter().rev() {
        if typ == b"file" && probe_swapfile_tag(src, is_uuid, value, sys) {
            return Some(src.clone());
        }
    }
    None
}

fn cannot_find(program_name: &[u8], spec: &[u8], sys: &mut dyn Sys) -> i32 {
    let mut msg = b"cannot find the device for ".to_vec();
    msg.extend_from_slice(spec);
    emit_stderr(sys, &format_ul_warnx(program_name, &msg));
    -1
}

fn do_swapoff(
    program_name: &[u8],
    orig_special: &[u8],
    quiet: bool,
    canonic: bool,
    verbose: bool,
    swaps: &[(Vec<u8>, Vec<u8>)],
    sys: &mut dyn Sys,
) -> Result<i32, i32> {
    if verbose {
        let mut line = b"swapoff ".to_vec();
        line.extend_from_slice(orig_special);
        line.push(b'\n');
        let _ = write_stdout_checked(sys, program_name, &line, 1);
    }

    let resolved: Vec<u8>;
    let special = if canonic {
        orig_special
    } else if let Some(val) = orig_special.strip_prefix(b"LABEL=") {
        let unq = val
            .strip_prefix(b"\"")
            .and_then(|v| v.strip_suffix(b"\""))
            .unwrap_or(val);
        match resolve_tag(false, unq, swaps, sys) {
            Some(p) => {
                resolved = p;
                &resolved
            }
            None => return Ok(cannot_find(program_name, orig_special, sys)),
        }
    } else if let Some(val) = orig_special.strip_prefix(b"UUID=") {
        let unq = val
            .strip_prefix(b"\"")
            .and_then(|v| v.strip_suffix(b"\""))
            .unwrap_or(val);
        match resolve_tag(true, unq, swaps, sys) {
            Some(p) => {
                resolved = p;
                &resolved
            }
            None => return Ok(cannot_find(program_name, orig_special, sys)),
        }
    } else {
        orig_special
    };

    match sys.swapoff_path(special) {
        Ok(()) => Ok(SWAPOFF_EX_OK),
        Err(1) => {
            emit_stderr(sys, &format_ul_warnx(program_name, b"Not superuser."));
            Err(SWAPOFF_EX_USAGE)
        }
        Err(12) => {
            let mut msg = orig_special.to_vec();
            msg.extend_from_slice(b": swapoff failed");
            emit_stderr(sys, &format_ul_warn(program_name, &msg, 12));
            Ok(SWAPOFF_EX_ENOMEM)
        }
        Err(errno) => {
            if !quiet {
                let mut msg = orig_special.to_vec();
                msg.extend_from_slice(b": swapoff failed");
                emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
            }
            Ok(SWAPOFF_EX_FAILURE)
        }
    }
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
            return SWAPOFF_EX_USAGE;
        }
    };

    let mut all = false;
    let mut verbose = false;
    let mut labels: Vec<Vec<u8>> = Vec::new();
    let mut uuids: Vec<Vec<u8>> = Vec::new();

    for ev in &parsed.events {
        match *ev {
            OptEvent::Help => {
                let text = help_text(program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => SWAPOFF_EX_OK,
                    Err(code) => code,
                };
            }
            OptEvent::Version => {
                let text = format_ul_version(program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => SWAPOFF_EX_OK,
                    Err(code) => code,
                };
            }
            OptEvent::Option { val, arg } => match val {
                x if x == b'h' as i32 => {
                    let text = help_text(program_name);
                    return match write_stdout_checked(sys, program_name, &text, 1) {
                        Ok(()) => SWAPOFF_EX_OK,
                        Err(code) => code,
                    };
                }
                x if x == b'V' as i32 => {
                    let text = format_ul_version(program_name);
                    return match write_stdout_checked(sys, program_name, &text, 1) {
                        Ok(()) => SWAPOFF_EX_OK,
                        Err(code) => code,
                    };
                }
                x if x == b'a' as i32 => all = true,
                x if x == b'v' as i32 => verbose = true,
                x if x == b'L' as i32 => labels.push(arg.unwrap_or_default().to_vec()),
                x if x == b'U' as i32 => uuids.push(arg.unwrap_or_default().to_vec()),
                _ => {}
            },
        }
    }

    if !all && labels.is_empty() && uuids.is_empty() && parsed.operands.is_empty() {
        emit_stderr(sys, &format_ul_warnx(program_name, b"bad usage"));
        emit_stderr(sys, &format_ul_try_help(program_name));
        return SWAPOFF_EX_USAGE;
    }

    if let Ok(fd) = sys.open_write_target(b"/proc/self/oom_score_adj", false) {
        let _ = sys.write_fd(fd, b"-1000");
        let _ = sys.close_fd(fd);
    }

    let swaps = parse_proc_swaps(sys);
    let mut status: i32 = 0;

    for lbl in &labels {
        match resolve_tag(false, lbl, &swaps, sys) {
            Some(spec) => match do_swapoff(program_name, &spec, false, true, verbose, &swaps, sys) {
                Ok(rc) => status |= rc,
                Err(exit_code) => return exit_code,
            },
            None => status |= cannot_find(program_name, lbl, sys),
        }
    }

    for uuid in &uuids {
        match resolve_tag(true, uuid, &swaps, sys) {
            Some(spec) => match do_swapoff(program_name, &spec, false, true, verbose, &swaps, sys) {
                Ok(rc) => status |= rc,
                Err(exit_code) => return exit_code,
            },
            None => status |= cannot_find(program_name, uuid, sys),
        }
    }

    for &op in &parsed.operands {
        match do_swapoff(program_name, op, false, false, verbose, &swaps, sys) {
            Ok(rc) => status |= rc,
            Err(exit_code) => return exit_code,
        }
    }

    if all {
        let mut nerrs = 0usize;
        let mut nsucc = 0usize;
        for (src, _) in swaps.iter().rev() {
            match do_swapoff(program_name, src, true, true, verbose, &swaps, sys) {
                Ok(SWAPOFF_EX_OK) => nsucc += 1,
                Ok(_) => nerrs += 1,
                Err(exit_code) => return exit_code,
            }
        }
        let fstab = parse_fstab_swaps(sys);
        for src in &fstab {
            if !swaps.iter().any(|(s, _)| s == src) {
                match do_swapoff(program_name, src, true, false, verbose, &swaps, sys) {
                    Ok(_) => {}
                    Err(exit_code) => return exit_code,
                }
            }
        }
        let all_rc = if nerrs == 0 {
            SWAPOFF_EX_OK
        } else if nsucc == 0 {
            SWAPOFF_EX_ALLERR
        } else {
            SWAPOFF_EX_SOMEOK
        };
        status |= all_rc;
    }

    status & 0xff
}
