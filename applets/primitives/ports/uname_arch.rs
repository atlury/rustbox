// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info, format_error,
    format_extra_operand, format_version,
};
use rustbox_core::getopt::{
    GetoptMode, OptEvent, OptSpec, parse_standard_options_scan_all,
};
use rustbox_sys::primitives::Sys;

use crate::common::{
    append_line, current_locale, emit_stderr, is_posixly_correct, };

// Field order is part of the uname output contract.
const FIELD_KEYS: &[u8; 8] = b"snrvmpio";

const UNAME_SPECS: [OptSpec<'static>; 12] = [
    OptSpec::flag("all", b'a'),
    OptSpec::flag("all-labeled", b'A'),
    OptSpec::flag("kernel-name", b's'),
    OptSpec::long_flag("sysname", b's' as i32),
    OptSpec::flag("nodename", b'n'),
    OptSpec::flag("kernel-release", b'r'),
    OptSpec::long_flag("release", b'r' as i32),
    OptSpec::flag("kernel-version", b'v'),
    OptSpec::flag("machine", b'm'),
    OptSpec::flag("processor", b'p'),
    OptSpec::flag("hardware-platform", b'i'),
    OptSpec::flag("operating-system", b'o'),
];

fn arch_help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    push_bytes!(out, b"Usage: ", program_name);
    out.extend_from_slice(
        b" [OPTION]...\n\
Print machine architecture.\n\n",
    );
    push_bytes!(out, HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION);
    append_ancillary_info(&mut out, "arch");
    out
}

fn uname_help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    push_bytes!(out, b"Usage: ", program_name);
    out.extend_from_slice(concat!(
        " [OPTION]...\n",
        "Print certain system information.  With no OPTION, same as -s.\n\n",
        "  -a, --all                print all information, in the following order,\n",
        "                             except omit -p and -i if unknown\n",
        "  -A, --all-labeled        print all information, one labeled field per line,\n",
        "                             except omit -p and -i if unknown\n",
        "  -s, --kernel-name        print the kernel name\n",
        "  -n, --nodename           print the network node hostname\n",
        "  -r, --kernel-release     print the kernel release\n",
        "  -v, --kernel-version     print the kernel version\n",
        "  -m, --machine            print the machine hardware name\n",
        "  -p, --processor          print the processor type (non-portable)\n",
        "  -i, --hardware-platform  print the hardware platform (non-portable)\n",
        "  -o, --operating-system   print the operating system\n",
    ).as_bytes());
    push_bytes!(out, HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION);
    append_ancillary_info(&mut out, "uname");
    out
}

pub fn run_arch(program_name: &[u8], args: &[&[u8]], sys: &mut Sys) -> i32 {
    let locale = current_locale(sys);
    let parsed = match parse_standard_options_scan_all(
        program_name,
        args,
        is_posixly_correct(sys),
        locale,
    ) {
        Ok(p) => p,
        Err(err) => {
            emit_stderr(sys, &err.stderr);
            return 1;
        }
    };
    for ev in &parsed.events {
        match ev {
            OptEvent::Help => {
                return crate::common::emit_stdout_exit(sys, program_name, &arch_help_text(program_name), 1);
            }
            OptEvent::Version => {
                return crate::common::emit_stdout_exit(sys, program_name, &format_version("arch", &["David MacKenzie", "Karel Zak"]), 1);
            }
            _ => {}
        }
    }
    if let Some(&first) = parsed.operands.first() {
        emit_stderr(sys, &format_extra_operand(program_name, first, locale));
        return 1;
    }
    match sys.uname() {
        Ok(u) => {
            let mut out = Vec::with_capacity(u.machine.len() + 1);
            append_line(&mut out, &u.machine);
            crate::common::emit_stdout_exit(sys, program_name, &out, 1)
        }
        Err(e) => {
            emit_stderr(sys, &format_error(program_name, Some(e), b"cannot get system name"));
            1
        }
    }
}

pub fn run_uname(program_name: &[u8], args: &[&[u8]], sys: &mut Sys) -> i32 {
    let locale = current_locale(sys);
    let parsed = parse_cli_or_ret!(
        program_name, args, &UNAME_SPECS, GetoptMode::Permute, locale, 1, sys
    );
    let mut selected = [false; 8];
    let mut all = false;
    let mut labeled = false;
    for ev in &parsed.events {
        match ev {
            OptEvent::Help => {
                return crate::common::emit_stdout_exit(sys, program_name, &uname_help_text(program_name), 1);
            }
            OptEvent::Version => {
                return crate::common::emit_stdout_exit(sys, program_name, &format_version("uname", &["David MacKenzie"]), 1);
            }
            OptEvent::Option { val, .. } => {
                let key = *val as u8;
                if matches!(key, b'a' | b'A') {
                    selected.fill(true);
                    all = true;
                    labeled = key == b'A';
                } else if let Some(i) = FIELD_KEYS.iter().position(|&k| k == key) {
                    selected[i] = true;
                }
            }
        }
    }
    if let Some(&first) = parsed.operands.first() {
        emit_stderr(sys, &format_extra_operand(program_name, first, locale));
        return 1;
    }
    if !selected.contains(&true) {
        selected[0] = true;
    }
    let identity = if selected[..5].contains(&true) {
        match sys.uname() {
            Ok(u) => Some(u),
            Err(e) => {
                emit_stderr(sys, &format_error(program_name, Some(e), b"cannot get system name"));
                return 1;
            }
        }
    } else {
        None
    };
    let u = identity.as_ref();
    let processor: Option<&[u8]> = if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        Some(b"arm")
    } else if cfg!(all(target_os = "macos", target_arch = "x86_64")) {
        Some(b"i386")
    } else {
        None
    };
    let os: Option<&[u8]> = if cfg!(target_os = "linux") { Some(b"GNU/Linux") }
        else if cfg!(target_os = "macos") { Some(b"Darwin") } else { None };
    let fields: [(&[u8], Option<&[u8]>); 8] = [
        (b"Kernel name", u.map(|u| u.sysname.as_slice())),
        (b"Node name", u.map(|u| u.nodename.as_slice())),
        (b"Kernel release", u.map(|u| u.release.as_slice())),
        (b"Kernel version", u.map(|u| u.version.as_slice())),
        (b"Machine", u.map(|u| u.machine.as_slice())),
        (b"Processor", processor),
        (b"Hardware platform", None),
        (b"Operating system", os),
    ];
    let mut out = Vec::new();
    let mut printed = false;
    for ((label, value), wanted) in fields.into_iter().zip(selected) {
        if !wanted || (all && value.is_none()) {
            continue;
        }
        let val = value.unwrap_or(b"unknown");
        if labeled {
            push_bytes!(out, label, b": ", val);
            out.push(b'\n');
        } else {
            if printed {
                out.push(b' ');
            }
            printed = true;
            out.extend_from_slice(val);
        }
    }
    if !labeled {
        out.push(b'\n');
    }

    crate::common::emit_stdout_exit(sys, program_name, &out, 1)
}
