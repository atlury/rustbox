// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info, format_error,
    format_extra_operand, format_version,
};
use rustbox_core::getopt::{
    GetoptMode, OptEvent, OptSpec, parse_getopt_long, parse_standard_options_scan_all,
};
use rustbox_sys::Sys;

use crate::common::{
    append_line, current_locale, emit_stderr, is_posixly_correct, write_stdout_checked,
};

const PRINT_KERNEL_NAME: u32 = 1;
const PRINT_NODENAME: u32 = 2;
const PRINT_KERNEL_RELEASE: u32 = 4;
const PRINT_KERNEL_VERSION: u32 = 8;
const PRINT_MACHINE: u32 = 16;
const PRINT_PROCESSOR: u32 = 32;
const PRINT_HARDWARE_PLATFORM: u32 = 64;
const PRINT_OPERATING_SYSTEM: u32 = 128;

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
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        b" [OPTION]...\n\
Print machine architecture.\n\n",
    );
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    append_ancillary_info(&mut out, "arch");
    out
}

fn uname_help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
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
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    append_ancillary_info(&mut out, "uname");
    out
}

pub fn run_arch(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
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
                let text = arch_help_text(program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Version => {
                let text = format_version("arch", &["David MacKenzie", "Karel Zak"]);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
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
            match write_stdout_checked(sys, program_name, &out, 1) {
                Ok(()) => 0,
                Err(code) => code,
            }
        }
        Err(e) => {
            emit_stderr(sys, &format_error(program_name, Some(e), b"cannot get system name"));
            1
        }
    }
}

pub fn run_uname(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
    let parsed = match parse_getopt_long(
        program_name,
        args,
        &UNAME_SPECS,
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
    let mut toprint: u32 = 0;
    let mut labeled = false;
    for ev in &parsed.events {
        match ev {
            OptEvent::Help => {
                let text = uname_help_text(program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Version => {
                let text = format_version("uname", &["David MacKenzie"]);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Option { val, .. } => match *val as u8 {
                b'a' => {
                    toprint = u32::MAX;
                    labeled = false;
                }
                b'A' => {
                    toprint = u32::MAX;
                    labeled = true;
                }
                b's' => toprint |= PRINT_KERNEL_NAME,
                b'n' => toprint |= PRINT_NODENAME,
                b'r' => toprint |= PRINT_KERNEL_RELEASE,
                b'v' => toprint |= PRINT_KERNEL_VERSION,
                b'm' => toprint |= PRINT_MACHINE,
                b'p' => toprint |= PRINT_PROCESSOR,
                b'i' => toprint |= PRINT_HARDWARE_PLATFORM,
                b'o' => toprint |= PRINT_OPERATING_SYSTEM,
                _ => {}
            },
        }
    }
    if let Some(&first) = parsed.operands.first() {
        emit_stderr(sys, &format_extra_operand(program_name, first, locale));
        return 1;
    }
    if toprint == 0 {
        toprint = PRINT_KERNEL_NAME;
    }
    let u = match sys.uname() {
        Ok(u) => u,
        Err(e) => {
            emit_stderr(sys, &format_error(program_name, Some(e), b"cannot get system name"));
            return 1;
        }
    };

    let fields: [(u32, &[u8], &[u8]); 8] = [
        (PRINT_KERNEL_NAME, b"Kernel name", &u.sysname),
        (PRINT_NODENAME, b"Node name", &u.nodename),
        (PRINT_KERNEL_RELEASE, b"Kernel release", &u.release),
        (PRINT_KERNEL_VERSION, b"Kernel version", &u.version),
        (PRINT_MACHINE, b"Machine", &u.machine),
        (PRINT_PROCESSOR, b"Processor", b"unknown"),
        (PRINT_HARDWARE_PLATFORM, b"Hardware platform", b"unknown"),
        (PRINT_OPERATING_SYSTEM, b"Operating system", b"GNU/Linux"),
    ];

    let mut out = Vec::new();
    let mut printed = false;
    for (mask, label, val) in fields {
        if (toprint & mask) == 0 {
            continue;
        }
        if toprint == u32::MAX && (mask == PRINT_PROCESSOR || mask == PRINT_HARDWARE_PLATFORM) {
            continue;
        }
        if labeled {
            out.extend_from_slice(label);
            out.extend_from_slice(b": ");
            out.extend_from_slice(val);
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

    match write_stdout_checked(sys, program_name, &out, 1) {
        Ok(()) => 0,
        Err(code) => code,
    }
}
