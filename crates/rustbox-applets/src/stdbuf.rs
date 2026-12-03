// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::diag::{
    Author, HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info,
    append_exec_status, append_try_help, format_error, format_version_authors,
};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::path::dirname_bytes;
use rustbox_core::quote::quote_locale;
use rustbox_core::size::{SizeError, parse_stdbuf_size};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const EXIT_CANCELED: i32 = 125;
const EXIT_CANNOT_INVOKE: i32 = 126;
const EXIT_ENOENT: i32 = 127;

const INPUT_LONG_VAL: i32 = 128;
const OUTPUT_LONG_VAL: i32 = 129;
const ERROR_LONG_VAL: i32 = 130;

const AUTHORS: &[Author] = &[Author {
    ascii: "Padraig Brady",
    utf8: "Pádraig Brady",
}];

const SPECS: [OptSpec<'static>; 6] = [
    OptSpec {
        long: "",
        short: Some(b'i'),
        arg_kind: OptArgKind::Required,
        val: b'i' as i32,
    },
    OptSpec {
        long: "",
        short: Some(b'o'),
        arg_kind: OptArgKind::Required,
        val: b'o' as i32,
    },
    OptSpec {
        long: "",
        short: Some(b'e'),
        arg_kind: OptArgKind::Required,
        val: b'e' as i32,
    },
    OptSpec {
        long: "input",
        short: None,
        arg_kind: OptArgKind::Required,
        val: INPUT_LONG_VAL,
    },
    OptSpec {
        long: "output",
        short: None,
        arg_kind: OptArgKind::Required,
        val: OUTPUT_LONG_VAL,
    },
    OptSpec {
        long: "error",
        short: None,
        arg_kind: OptArgKind::Required,
        val: ERROR_LONG_VAL,
    },
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " OPTION... COMMAND\n",
            "Run COMMAND, with modified buffering operations for its standard streams.\n\n",
            "Mandatory arguments to long options are mandatory for short options too.\n",
            "  -i, --input=MODE   adjust standard input stream buffering\n",
            "  -o, --output=MODE  adjust standard output stream buffering\n",
            "  -e, --error=MODE   adjust standard error stream buffering\n",
        )
        .as_bytes(),
    );
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    out.extend_from_slice(
        concat!(
            "\n",
            "If MODE is 'L' the corresponding stream will be line buffered.\n",
            "This option is invalid with standard input.\n\n",
            "If MODE is '0' the corresponding stream will be unbuffered.\n\n",
            "Otherwise MODE is a number which may be followed by one of the following:\n",
            "KB 1000, K 1024, MB 1000*1000, M 1024*1024, and so on for G,T,P,E,Z,Y,R,Q.\n",
            "Binary prefixes can be used, too: KiB=K, MiB=M, and so on.\n",
            "In this case the corresponding stream will be fully buffered with the buffer\n",
            "size set to MODE bytes.\n\n",
            "NOTE: If COMMAND adjusts the buffering of its standard streams ('tee' does\n",
            "for example) then that will override corresponding changes by 'stdbuf'.\n",
            "Also some filters (like 'dd' and 'cat' etc.) don't use streams for I/O,\n",
            "and are thus unaffected by 'stdbuf' settings.\n",
        )
        .as_bytes(),
    );
    append_exec_status(&mut out, "stdbuf");
    append_ancillary_info(&mut out, "stdbuf");
    out
}

#[derive(Clone, Copy)]
enum BufSpec {
    Line,
    Size(usize),
}

fn push_unique_dir(dirs: &mut Vec<Vec<u8>>, dir: &[u8]) {
    let clean = if dir.is_empty() { b"." } else { dir };
    if !dirs.iter().any(|d| d.as_slice() == clean) {
        dirs.push(clean.to_vec());
    }
}

fn find_libstdbuf(program_name: &[u8], sys: &dyn Sys) -> Option<Vec<u8>> {
    let mut dirs: Vec<Vec<u8>> = Vec::new();
    if program_name.contains(&b'/') {
        push_unique_dir(&mut dirs, dirname_bytes(program_name));
    } else if let Some(path_env) = sys.env_var(b"PATH") {
        let base_name = program_name
            .rsplit(|&b| b == b'/')
            .next()
            .unwrap_or(program_name);
        for entry in path_env.split(|&b| b == b':') {
            let dir = if entry.is_empty() { b"." } else { entry };
            let mut exe_cand = dir.to_vec();
            if !exe_cand.ends_with(b"/") {
                exe_cand.push(b'/');
            }
            exe_cand.extend_from_slice(base_name);
            if sys.stat(&exe_cand, true).is_ok() {
                push_unique_dir(&mut dirs, dir);
                if let Ok(resolved) = sys.readlink(&exe_cand) {
                    if resolved.contains(&b'/') {
                        push_unique_dir(&mut dirs, dirname_bytes(&resolved));
                    }
                }
            }
        }
    }
    if let Ok(exe) = sys.readlink(b"/proc/self/exe") {
        push_unique_dir(&mut dirs, dirname_bytes(&exe));
    }

    let mut candidates: Vec<Vec<u8>> = Vec::new();
    for dir in dirs {
        for suffix in [
            b"/libstdbuf.so".as_slice(),
            b"/../libexec/coreutils/libstdbuf.so".as_slice(),
            b"/../lib/coreutils/libstdbuf.so".as_slice(),
        ] {
            let mut p = dir.clone();
            if p.ends_with(b"/") {
                p.pop();
            }
            p.extend_from_slice(suffix);
            candidates.push(p);
        }
    }
    candidates.push(b"/usr/local/libexec/coreutils/libstdbuf.so".to_vec());
    candidates.push(b"/usr/libexec/coreutils/libstdbuf.so".to_vec());

    for candidate in candidates {
        if sys.stat(&candidate, true).is_ok() {
            return Some(candidate);
        }
    }
    None
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
    let parsed = match parse_getopt_long(
        program_name,
        args,
        &SPECS,
        GetoptMode::StopAtFirstNonOpt,
        is_posixly_correct(sys),
        locale,
    ) {
        Ok(p) => p,
        Err(err) => {
            emit_stderr(sys, &err.stderr);
            return EXIT_CANCELED;
        }
    };

    let mut specs: [Option<BufSpec>; 3] = [None; 3]; // 0=stdin, 1=stdout, 2=stderr

    for ev in &parsed.events {
        match *ev {
            OptEvent::Help => {
                let text = help_text(program_name);
                return match write_stdout_checked(sys, program_name, &text, EXIT_CANCELED) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Version => {
                let text = format_version_authors("stdbuf", AUTHORS, locale);
                return match write_stdout_checked(sys, program_name, &text, EXIT_CANCELED) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Option { val, arg } => {
                let (fd_idx, flag_name): (usize, &[u8]) = if val == b'i' as i32 {
                    (0, b"-i")
                } else if val == INPUT_LONG_VAL {
                    (0, b"--input")
                } else if val == b'o' as i32 {
                    (1, b"-o")
                } else if val == OUTPUT_LONG_VAL {
                    (1, b"--output")
                } else if val == b'e' as i32 {
                    (2, b"-e")
                } else if val == ERROR_LONG_VAL {
                    (2, b"--error")
                } else {
                    continue;
                };
                let raw_val = arg.unwrap_or_default();
                let mut trimmed_start = 0usize;
                while trimmed_start < raw_val.len() && raw_val[trimmed_start].is_ascii_whitespace()
                {
                    trimmed_start += 1;
                }
                let trimmed = &raw_val[trimmed_start..];
                if fd_idx == 0 && trimmed.starts_with(b"L") {
                    emit_stderr(
                        sys,
                        &format_error(
                            program_name,
                            None,
                            b"line buffering standard input is meaningless",
                        ),
                    );
                    let mut t = Vec::new();
                    append_try_help(&mut t, program_name);
                    emit_stderr(sys, &t);
                    return EXIT_CANCELED;
                }
                if trimmed == b"L" {
                    specs[fd_idx] = Some(BufSpec::Line);
                } else {
                    match parse_stdbuf_size(trimmed) {
                        Ok(sz) => specs[fd_idx] = Some(BufSpec::Size(sz)),
                        Err(err) => {
                            let errno = if err == SizeError::Overflow {
                                Some(75) // EOVERFLOW ("Value too large for defined data type")
                            } else {
                                None
                            };
                            let mut msg = Vec::from(&b"invalid "[..]);
                            msg.extend_from_slice(flag_name);
                            msg.extend_from_slice(b" argument ");
                            msg.extend_from_slice(&quote_locale(trimmed, locale));
                            emit_stderr(sys, &format_error(program_name, errno, &msg));
                            return EXIT_CANCELED;
                        }
                    }
                }
            }
        }
    }

    if parsed.operands.is_empty() {
        emit_stderr(sys, &format_error(program_name, None, b"missing operand"));
        let mut t = Vec::new();
        append_try_help(&mut t, program_name);
        emit_stderr(sys, &t);
        return EXIT_CANCELED;
    }

    if specs.iter().all(|s| s.is_none()) {
        emit_stderr(
            sys,
            &format_error(
                program_name,
                None,
                b"you must specify a buffering mode option",
            ),
        );
        let mut t = Vec::new();
        append_try_help(&mut t, program_name);
        emit_stderr(sys, &t);
        return EXIT_CANCELED;
    }

    let Some(lib_path) = find_libstdbuf(program_name, sys) else {
        let mut msg = Vec::from(&b"failed to find "[..]);
        msg.extend_from_slice(&quote_locale(b"libstdbuf.so", locale));
        emit_stderr(sys, &format_error(program_name, None, &msg));
        return EXIT_CANCELED;
    };

    let ld_preload_val = match sys.env_var(b"LD_PRELOAD") {
        Some(old) => {
            let mut v = old;
            v.push(b':');
            v.extend_from_slice(&lib_path);
            v
        }
        None => lib_path,
    };

    let mut env_storage: Vec<(&[u8], Vec<u8>)> = Vec::new();
    env_storage.push((b"LD_PRELOAD", ld_preload_val));
    for (idx, key) in [
        (0, b"_STDBUF_I".as_slice()),
        (1, b"_STDBUF_O".as_slice()),
        (2, b"_STDBUF_E".as_slice()),
    ] {
        if let Some(sp) = specs[idx] {
            let val = match sp {
                BufSpec::Line => b"L".to_vec(),
                BufSpec::Size(sz) => format!("{sz}").into_bytes(),
            };
            env_storage.push((key, val));
        }
    }

    let env_refs: Vec<(&[u8], &[u8])> = env_storage
        .iter()
        .map(|(k, v)| (*k, v.as_slice()))
        .collect();
    let cmd = parsed.operands[0];
    if sys.take_stderr_error() {
        return EXIT_CANCELED;
    }
    let errno = sys.execvp_with_env(cmd, &parsed.operands, &env_refs);
    let mut msg = Vec::from(&b"failed to run command "[..]);
    msg.extend_from_slice(&quote_locale(cmd, locale));
    emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
    if errno == 2 {
        EXIT_ENOENT
    } else {
        EXIT_CANNOT_INVOKE
    }
}
