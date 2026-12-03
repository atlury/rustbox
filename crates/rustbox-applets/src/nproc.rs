// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info, format_error,
    format_extra_operand, format_version,
};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::quote::quote_locale;
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const ALL_OPTION: i32 = 256;
const IGNORE_OPTION: i32 = 257;

const SPECS: [OptSpec<'static>; 2] = [
    OptSpec {
        long: "all",
        short: None,
        arg_kind: OptArgKind::None,
        val: ALL_OPTION,
    },
    OptSpec {
        long: "ignore",
        short: None,
        arg_kind: OptArgKind::Required,
        val: IGNORE_OPTION,
    },
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(concat!(
        " [OPTION]...\n",
        "Print the number of processing units available to the current process,\n",
        "which may be less than the number of online processors.\n",
        "If the 'OMP_NUM_THREADS' or 'OMP_THREAD_LIMIT' environment variables are set,\n",
        "then they will determine the minimum and maximum returned value respectively.\n\n",
        "      --all\n",
        "         print the number of installed processors,\n",
        "         disregarding any OpenMP environment variables, or CPU quotas.\n",
        "      --ignore=N\n",
        "         if possible, exclude N processing units.\n",
        "         The result is guaranteed to be at least 1.\n",
    ).as_bytes());
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    append_ancillary_info(&mut out, "nproc");
    out
}

fn parse_u64_strict(bytes: &[u8]) -> Option<u64> {
    let mut i = 0;
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    if i < bytes.len() && bytes[i] == b'+' {
        i += 1;
    }
    if i >= bytes.len() || !bytes[i].is_ascii_digit() {
        return None;
    }
    let mut val: u64 = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if !b.is_ascii_digit() {
            return None;
        }
        val = val.saturating_mul(10).saturating_add((b - b'0') as u64);
        i += 1;
    }
    Some(val)
}

fn parse_omp_threads(val: &[u8]) -> Option<u64> {
    let mut i = 0;
    while i < val.len() && val[i].is_ascii_whitespace() {
        i += 1;
    }
    let mut num: u64 = 0;
    let mut digits = 0;
    while i < val.len() && val[i].is_ascii_digit() {
        num = num.saturating_mul(10).saturating_add((val[i] - b'0') as u64);
        digits += 1;
        i += 1;
    }
    if digits == 0 || num == 0 {
        return None;
    }
    while i < val.len() && val[i].is_ascii_whitespace() {
        i += 1;
    }
    if i == val.len() || val[i] == b',' {
        Some(num)
    } else {
        None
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
            return 1;
        }
    };

    let mut all = false;
    let mut ignore: u64 = 0;
    for ev in &parsed.events {
        match ev {
            OptEvent::Help => {
                let text = help_text(program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Version => {
                let text = format_version("nproc", &["Giuseppe Scrivano"]);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Option { val, arg } => match *val {
                ALL_OPTION => all = true,
                IGNORE_OPTION => {
                    let s = arg.unwrap_or(b"");
                    let Some(n) = parse_u64_strict(s) else {
                        let mut msg = Vec::from(&b"invalid number: "[..]);
                        msg.extend_from_slice(&quote_locale(s, locale));
                        emit_stderr(sys, &format_error(program_name, None, &msg));
                        return 1;
                    };
                    ignore = n;
                }
                _ => {}
            },
        }
    }

    if let Some(&first) = parsed.operands.first() {
        emit_stderr(sys, &format_extra_operand(program_name, first, locale));
        return 1;
    }

    let mut nproc = sys.nproc(all) as u64;
    if !all {
        let omp_limit = sys
            .env_var(b"OMP_THREAD_LIMIT")
            .and_then(|v| parse_omp_threads(&v))
            .unwrap_or(u64::MAX);
        if let Some(omp_num) = sys.env_var(b"OMP_NUM_THREADS").and_then(|v| parse_omp_threads(&v)) {
            nproc = omp_num.min(omp_limit);
        } else {
            nproc = nproc.min(omp_limit);
        }
    }

    let result = if ignore < nproc { nproc - ignore } else { 1 };
    let line = format!("{result}\n");
    match write_stdout_checked(sys, program_name, line.as_bytes(), 1) {
        Ok(()) => 0,
        Err(code) => code,
    }
}
