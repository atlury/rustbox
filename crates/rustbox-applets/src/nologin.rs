// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::util_linux::{format_ul_try_help, format_ul_version};
use rustbox_sys::Sys;

use crate::common::{emit_stderr, write_stdout_checked};

const S_IFMT: u32 = 0o170000;
const S_IFREG: u32 = 0o100000;

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let short = short_program_name(program_name);
    let mut out = Vec::new();
    out.extend_from_slice(b"\nUsage:\n ");
    out.extend_from_slice(short);
    out.extend_from_slice(
        b" [options]\n\nPolitely refuse a login.\n\nOptions:\n -c, --command <command>  does nothing (for compatibility with su -c)\n -h, --help               display this help\n -V, --version            display version\n\nFor more details see nologin(8).\n",
    );
    out
}

fn getopt_err(program_name: &[u8], body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(program_name.len() + body.len() + 64);
    out.extend_from_slice(program_name);
    out.extend_from_slice(b": ");
    out.extend_from_slice(body);
    out.push(b'\n');
    out.extend_from_slice(&format_ul_try_help(program_name));
    out
}

enum ParsedAction {
    Help,
    ShortVersion,
    Continue,
}

fn parse_nologin_args(program_name: &[u8], args: &[&[u8]]) -> Result<ParsedAction, Vec<u8>> {
    const LONG_OPTS: [(&[u8], bool, u8); 11] = [
        (b"command", true, b'c'),
        (b"init-file", true, 1),
        (b"interactive", false, b'i'),
        (b"login", false, b'l'),
        (b"noprofile", false, 2),
        (b"norc", false, 3),
        (b"posix", false, 4),
        (b"rcfile", true, 5),
        (b"restricted", false, b'r'),
        (b"help", false, b'h'),
        (b"version", false, b'V'),
    ];

    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i];
        if arg == b"--" {
            break;
        }
        if let Some(long_part) = arg.strip_prefix(b"--") {
            let (name, val_eq) = match long_part.iter().position(|&b| b == b'=') {
                Some(eq) => (&long_part[..eq], Some(&long_part[eq + 1..])),
                None => (long_part, None),
            };
            let mut matched: Option<usize> = None;
            let mut ambig = false;
            for (idx, (lname, _, _)) in LONG_OPTS.iter().enumerate() {
                if *lname == name {
                    matched = Some(idx);
                    ambig = false;
                    break;
                }
                if lname.starts_with(name) {
                    if matched.is_some() {
                        ambig = true;
                    } else {
                        matched = Some(idx);
                    }
                }
            }
            let Some(m) = matched else {
                let mut msg = Vec::from(&b"unrecognized option '"[..]);
                msg.extend_from_slice(arg);
                msg.push(b'\'');
                return Err(getopt_err(program_name, &msg));
            };
            if ambig {
                let mut msg = Vec::from(&b"option '"[..]);
                msg.extend_from_slice(arg);
                msg.extend_from_slice(b"' is ambiguous");
                return Err(getopt_err(program_name, &msg));
            }
            let (lname, takes_arg, code) = LONG_OPTS[m];
            if takes_arg {
                if val_eq.is_none() {
                    if i + 1 >= args.len() {
                        let mut msg = Vec::from(&b"option '--"[..]);
                        msg.extend_from_slice(lname);
                        msg.extend_from_slice(b"' requires an argument");
                        return Err(getopt_err(program_name, &msg));
                    }
                    i += 1;
                }
            } else if val_eq.is_some() {
                let mut msg = Vec::from(&b"option '--"[..]);
                msg.extend_from_slice(lname);
                msg.extend_from_slice(b"' doesn't allow an argument");
                return Err(getopt_err(program_name, &msg));
            }
            if code == b'h' {
                return Ok(ParsedAction::Help);
            }
            if code == b'V' {
                return Ok(ParsedAction::ShortVersion);
            }
        } else if arg.starts_with(b"-") && arg.len() > 1 {
            let mut j = 1usize;
            while j < arg.len() {
                let ch = arg[j];
                match ch {
                    b'c' => {
                        if j + 1 < arg.len() {
                            break;
                        }
                        if i + 1 >= args.len() {
                            return Err(getopt_err(
                                program_name,
                                b"option requires an argument -- 'c'",
                            ));
                        }
                        i += 1;
                        break;
                    }
                    b'i' | b'l' | b'r' => {}
                    b'h' => return Ok(ParsedAction::Help),
                    b'V' => return Ok(ParsedAction::ShortVersion),
                    _ => {
                        let msg = [b'i', b'n', b'v', b'a', b'l', b'i', b'd', b' ', b'o', b'p', b't', b'i', b'o', b'n', b' ', b'-', b'-', b' ', b'\'', ch, b'\''];
                        return Err(getopt_err(program_name, &msg));
                    }
                }
                j += 1;
            }
        }
        i += 1;
    }

    Ok(ParsedAction::Continue)
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    match parse_nologin_args(program_name, args) {
        Ok(ParsedAction::Help) => {
            let text = help_text(program_name);
            let _ = write_stdout_checked(sys, program_name, &text, 1);
            return 1;
        }
        Ok(ParsedAction::ShortVersion) => {
            let text = format_ul_version(program_name);
            let _ = write_stdout_checked(sys, program_name, &text, 1);
            return 1;
        }
        Ok(ParsedAction::Continue) => {}
        Err(err) => {
            emit_stderr(sys, &err);
            return 1;
        }
    }

    if let Ok(st) = sys.stat(b"/etc/nologin.txt", true) {
        if (st.mode & S_IFMT) == S_IFREG {
            if let Ok(content) = sys.read_file(b"/etc/nologin.txt") {
                let _ = write_stdout_checked(sys, program_name, &content, 1);
                return 1;
            }
        }
    }

    let _ = write_stdout_checked(
        sys,
        program_name,
        b"This account is currently not available.\n",
        1,
    );
    1
}
