// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::diag::{format_error, format_extra_operand, format_version};
use rustbox_core::getopt::{GetoptMode, OptEvent, OptSpec};
use rustbox_core::quote::quote_locale;
use rustbox_sys::primitives::Sys;

use crate::common::{current_locale, emit_stderr, write_stdout_checked};

const ALL_OPTION: i32 = 256;
const IGNORE_OPTION: i32 = 257;

const SPECS: [OptSpec<'static>; 2] = [
    OptSpec::long_flag("all", ALL_OPTION),
    OptSpec::long_req("ignore", IGNORE_OPTION),
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    crate::common::gnu_help(
        program_name,
        concat!(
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
        )
        .as_bytes(),
        b"",
        "nproc",
    )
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

// Only the first nesting level sets the minimum. Reject a malformed
// suffix as well, and require a single integer for OMP_THREAD_LIMIT.
fn parse_omp_threads(val: &[u8], list: bool) -> Option<u64> {
    let mut first = None;
    let mut i = 0;
    loop {
        while i < val.len() && val[i].is_ascii_whitespace() {
            i += 1;
        }
        let mut num = 0u64;
        while i < val.len() && val[i].is_ascii_digit() {
            let digit = (val[i] - b'0') as u64;
            if num > (u64::MAX - digit) / 10 {
                return None;
            }
            num = num * 10 + digit;
            i += 1;
        }
        if num == 0 {
            return None;
        }
        if first.is_none() {
            first = Some(num);
        }
        while i < val.len() && val[i].is_ascii_whitespace() {
            i += 1;
        }
        if i == val.len() {
            return first;
        }
        if !list || val[i] != b',' {
            return None;
        }
        i += 1;
    }
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut Sys) -> i32 {
    let locale = current_locale(sys);
    let parsed = parse_cli_or_ret!(
        program_name, args, &SPECS, GetoptMode::Permute, locale, 1, sys
    );

    let mut all = false;
    let mut ignore: u64 = 0;
    for ev in &parsed.events {
        match ev {
            OptEvent::Help => {
                return crate::common::emit_stdout_exit(sys, program_name, &help_text(program_name), 1);
            }
            OptEvent::Version => {
                return crate::common::emit_stdout_exit(sys, program_name, &format_version("nproc", &["Giuseppe Scrivano"]), 1);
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
    if nproc == 0 {
        let message: &[u8] = if all {
            b"cannot determine installed processor count"
        } else {
            b"cannot determine available processor count"
        };
        emit_stderr(sys, &format_error(program_name, None, message));
        return 1;
    }
    if !all {
        let minimum = sys
            .env_var(b"OMP_NUM_THREADS")
            .and_then(|v| parse_omp_threads(&v, true))
            .unwrap_or(1);
        let maximum = sys
            .env_var(b"OMP_THREAD_LIMIT")
            .and_then(|v| parse_omp_threads(&v, false))
            .unwrap_or(u64::MAX);
        nproc = nproc.max(minimum).min(maximum);
    }

    let result = if ignore < nproc { nproc - ignore } else { 1 };
    let line = format!("{result}\n");
    match write_stdout_checked(sys, program_name, line.as_bytes(), 1) {
        Ok(()) => 0,
        Err(code) => code,
    }
}
