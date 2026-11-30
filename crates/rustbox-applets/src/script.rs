// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::diag::{format_error, short_program_name};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{format_ul_version, parse_ul_size_or_err};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const SPECS: [OptSpec<'static>; 16] = [
    OptSpec { long: "log-in", short: Some(b'I'), arg_kind: OptArgKind::Required, val: b'I' as i32 },
    OptSpec { long: "log-out", short: Some(b'O'), arg_kind: OptArgKind::Required, val: b'O' as i32 },
    OptSpec { long: "log-io", short: Some(b'B'), arg_kind: OptArgKind::Required, val: b'B' as i32 },
    OptSpec { long: "log-timing", short: Some(b'T'), arg_kind: OptArgKind::Required, val: b'T' as i32 },
    OptSpec { long: "timing", short: Some(b't'), arg_kind: OptArgKind::Optional, val: b't' as i32 },
    OptSpec { long: "logging-format", short: Some(b'm'), arg_kind: OptArgKind::Required, val: b'm' as i32 },
    OptSpec { long: "append", short: Some(b'a'), arg_kind: OptArgKind::None, val: b'a' as i32 },
    OptSpec { long: "command", short: Some(b'c'), arg_kind: OptArgKind::Required, val: b'c' as i32 },
    OptSpec { long: "return", short: Some(b'e'), arg_kind: OptArgKind::None, val: b'e' as i32 },
    OptSpec { long: "flush", short: Some(b'f'), arg_kind: OptArgKind::None, val: b'f' as i32 },
    OptSpec { long: "force", short: None, arg_kind: OptArgKind::None, val: 256 },
    OptSpec { long: "echo", short: Some(b'E'), arg_kind: OptArgKind::Required, val: b'E' as i32 },
    OptSpec { long: "output-limit", short: Some(b'o'), arg_kind: OptArgKind::Required, val: b'o' as i32 },
    OptSpec { long: "quiet", short: Some(b'q'), arg_kind: OptArgKind::None, val: b'q' as i32 },
    OptSpec { long: "", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
    OptSpec { long: "", short: Some(b'V'), arg_kind: OptArgKind::None, val: b'V' as i32 },
];

fn emit_out(sys: &mut dyn Sys, prog: &[u8], data: &[u8]) -> i32 {
    match write_stdout_checked(sys, prog, data, 1) {
        Ok(()) => 0,
        Err(rc) => rc,
    }
}

fn format_help(prog: &[u8]) -> Vec<u8> {
    let p = String::from_utf8_lossy(prog);
    format!(
        "\nUsage:\n {p} [options] [<file>] [-- <command> [<argument>...]]\n\nMake a typescript of a terminal session.\n\nOptions:\n -I, --log-in <file>           log stdin to file\n -O, --log-out <file>          log stdout to file (default)\n -B, --log-io <file>           log stdin and stdout to file\n\n -T, --log-timing <file>       log timing information to file\n -t[<file>], --timing[=<file>] deprecated alias to -T (default file is stderr)\n -m, --logging-format <name>   force to 'classic' or 'advanced' format\n\n -a, --append                  append to the log file\n -c, --command <command>       run <command> rather than an interactive shell\n                                 (alternative to '-- <command> [<argument...>]')\n -e, --return                  return exit code of the child process\n -f, --flush                   run flush after each write\n     --force                   use output file even when it is a link\n -E, --echo <when>             echo input in session (auto, always or never)\n -o, --output-limit <size>     terminate if output files exceed size\n -q, --quiet                   be quiet\n\n -h, --help                    display this help\n -V, --version                 display version\n\nArguments:\n Values for <size> may be followed by a suffix: KiB, MiB,\n GiB, TiB, PiB, EiB, ZiB, or YiB (where the \"iB\" is optional).\n\nFor more details see script(1).\n"
    )
    .into_bytes()
}

fn split_dashdash_cmd<'a>(args: &'a [&'a [u8]]) -> (usize, Option<&'a [&'a [u8]]>) {
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i];
        if a == b"--" {
            if i + 1 < args.len() {
                return (i, Some(&args[i + 1..]));
            }
            return (args.len(), None);
        }
        if a.starts_with(b"-") && a.len() >= 2 && !a.starts_with(b"--") {
            let last = a[a.len() - 1];
            if matches!(last, b'I' | b'O' | b'B' | b'T' | b'm' | b'c' | b'E' | b'o') && a.len() == 2 {
                i += 1;
            }
        } else if matches!(
            a,
            b"--log-in"
                | b"--log-out"
                | b"--log-io"
                | b"--log-timing"
                | b"--logging-format"
                | b"--command"
                | b"--echo"
                | b"--output-limit"
        ) {
            i += 1;
        }
        i += 1;
    }
    (args.len(), None)
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let prog = short_program_name(program_name);
    let (opt_end, dashdash_cmd) = split_dashdash_cmd(args);
    let parsed = match parse_getopt_long(
        prog,
        &args[..opt_end],
        &SPECS,
        GetoptMode::Permute,
        is_posixly_correct(sys),
        current_locale(sys),
    ) {
        Ok(p) => p,
        Err(e) => {
            let _ = emit_stderr(sys, &e.stderr);
            return 1;
        }
    };

    let mut log_out: Option<Vec<u8>> = None;
    let mut append = false;
    let mut command: Option<Vec<u8>> = None;
    let mut ret_child = false;
    let mut flush = false;
    let mut echo = true;
    let mut output_limit: Option<u64> = None;
    let mut quiet = false;

    for ev in parsed.events {
        match ev {
            OptEvent::Help => {
                let h = format_help(prog);
                return emit_out(sys, prog, &h);
            }
            OptEvent::Version => {
                let v = format_ul_version(prog);
                return emit_out(sys, prog, &v);
            }
            OptEvent::Option { val, arg } => match val {
                79 | 66 => log_out = arg.map(|a| a.to_vec()),
                97 => append = true,
                99 => command = arg.map(|a| a.to_vec()),
                101 => ret_child = true,
                102 => flush = true,
                113 => quiet = true,
                69 => match arg.unwrap_or(b"") {
                    b"auto" | b"always" => echo = true,
                    b"never" => echo = false,
                    other => {
                        let msg = format!(
                            "{}: unsupported echo mode: '{}'\n",
                            String::from_utf8_lossy(prog),
                            String::from_utf8_lossy(other)
                        );
                        let _ = emit_stderr(sys, msg.as_bytes());
                        return 1;
                    }
                },
                111 => match parse_ul_size_or_err(prog, arg.unwrap_or(b""), b"failed to parse output limit") {
                    Ok(v) => output_limit = Some(v),
                    Err(e) => {
                        let _ = emit_stderr(sys, &e);
                        return 1;
                    }
                },
                104 => {
                    let h = format_help(prog);
                    return emit_out(sys, prog, &h);
                }
                86 => {
                    let v = format_ul_version(prog);
                    return emit_out(sys, prog, &v);
                }
                _ => {}
            },
        }
    }

    let out_path: Vec<u8> = match log_out {
        Some(p) => p,
        None => parsed
            .operands
            .first()
            .map(|p| p.to_vec())
            .unwrap_or_else(|| b"typescript".to_vec()),
    };

    let out_fd = match sys.open_write_target(&out_path, append) {
        Ok(fd) => fd,
        Err(e) => {
            let msg = format_error(prog, Some(e), &out_path);
            let _ = emit_stderr(sys, &msg);
            return 1;
        }
    };

    if !quiet {
        let msg = format!(
            "Script started, output log file is '{}'.\n",
            String::from_utf8_lossy(&out_path)
        );
        let _ = emit_out(sys, prog, msg.as_bytes());
    }

    let shell = sys
        .env_var(b"SHELL")
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| b"/bin/sh".to_vec());

    let pty_res = sys.run_pty_script(
        &shell,
        command.as_deref(),
        dashdash_cmd,
        echo,
        Some(out_fd),
        output_limit,
        flush,
    );
    let _ = sys.close_fd(out_fd);

    match pty_res {
        Ok((child_code, _limit_hit)) => {
            if !quiet {
                let _ = emit_out(sys, prog, b"Script done.\n");
            }
            if ret_child { child_code } else { 0 }
        }
        Err((msg, err)) => {
            let e = format_error(prog, Some(err), msg);
            let _ = emit_stderr(sys, &e);
            1
        }
    }
}
