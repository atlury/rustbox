// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::util_linux::{
    format_ul_try_help, format_ul_version, format_ul_warn, format_ul_warnx,
};
use rustbox_sys::Sys;

use crate::common::{emit_stderr, write_stdout_checked};

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let short = short_program_name(program_name);
    let mut out = Vec::new();
    out.extend_from_slice(b"\nUsage:\n ");
    out.extend_from_slice(short);
    out.extend_from_slice(
        b" [options] [-t <type>] [fs-options] <device> [<size>]\n\nMake a Linux filesystem.\n\nOptions:\n -t, --type=<type>  filesystem type; when unspecified, ext2 is used\n     fs-options     parameters for the real filesystem builder\n     <device>       path to the device to be used\n     <size>         number of blocks to be used on the device\n -V, --verbose      explain what is being done;\n                      specifying -V more than once will cause a dry-run\n -h, --help         display this help\n -V, --version      display version\n\nFor more details see mkfs(8).\n",
    );
    out
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if args == [b"-V"] {
        let text = format_ul_version(program_name);
        return match write_stdout_checked(sys, program_name, &text, 1) {
            Ok(()) => 0,
            Err(code) => code,
        };
    }

    let mut fstype: Option<&[u8]> = None;
    let mut verbose = 0usize;
    let mut optind = 0usize;

    'outer: while optind < args.len() {
        let arg = args[optind];
        if arg == b"--" {
            optind += 1;
            break;
        }
        if !arg.starts_with(b"-") || arg == b"-" {
            break;
        }
        if let Some(long_part) = arg.strip_prefix(b"--") {
            let (name, val_eq) = match long_part.iter().position(|&b| b == b'=') {
                Some(eq) => (&long_part[..eq], Some(&long_part[eq + 1..])),
                None => (long_part, None),
            };
            let matches_t = !name.is_empty() && b"type".starts_with(name);
            let matches_v = !name.is_empty() && b"verbose".starts_with(name);
            let matches_ver = !name.is_empty() && b"version".starts_with(name);
            let matches_h = !name.is_empty() && b"help".starts_with(name);
            let match_count = (matches_t as u8) + (matches_v as u8) + (matches_ver as u8) + (matches_h as u8);
            if match_count != 1 {
                break;
            }
            if matches_t {
                if let Some(v) = val_eq {
                    fstype = Some(v);
                } else if optind + 1 < args.len() {
                    optind += 1;
                    fstype = Some(args[optind]);
                } else {
                    break;
                }
            } else if matches_v {
                if val_eq.is_some() {
                    break;
                }
                verbose += 1;
            } else if matches_ver {
                if val_eq.is_some() {
                    break;
                }
                let text = format_ul_version(program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            } else if matches_h {
                if val_eq.is_some() {
                    break;
                }
                let text = help_text(program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            optind += 1;
        } else {
            let mut j = 1usize;
            while j < arg.len() {
                match arg[j] {
                    b'V' => verbose += 1,
                    b'h' => {
                        let text = help_text(program_name);
                        return match write_stdout_checked(sys, program_name, &text, 1) {
                            Ok(()) => 0,
                            Err(code) => code,
                        };
                    }
                    b't' => {
                        if j + 1 < arg.len() {
                            fstype = Some(&arg[j + 1..]);
                            break;
                        } else if optind + 1 < args.len() {
                            optind += 1;
                            fstype = Some(args[optind]);
                            break;
                        } else {
                            break 'outer;
                        }
                    }
                    _ => break 'outer,
                }
                j += 1;
            }
            optind += 1;
        }
    }

    if optind >= args.len() {
        emit_stderr(sys, &format_ul_warnx(program_name, b"no device specified"));
        emit_stderr(sys, &format_ul_try_help(program_name));
        return 1;
    }

    let fs = fstype.unwrap_or(b"ext2");
    let mut progname = Vec::with_capacity(5 + fs.len());
    progname.extend_from_slice(b"mkfs.");
    progname.extend_from_slice(fs);

    let mut child_argv: Vec<&[u8]> = Vec::with_capacity(1 + args.len() - optind);
    child_argv.push(&progname);
    child_argv.extend_from_slice(&args[optind..]);

    if verbose > 0 {
        let mut msg = format_ul_version(program_name);
        for &a in &child_argv {
            msg.extend_from_slice(a);
            msg.push(b' ');
        }
        msg.push(b'\n');
        if let Err(code) = write_stdout_checked(sys, program_name, &msg, 1) {
            return code;
        }
        if verbose > 1 {
            return 0;
        }
    }

    let errno = sys.execvp(&progname, &child_argv);
    let mut emsg = Vec::with_capacity(18 + progname.len());
    emsg.extend_from_slice(b"failed to execute ");
    emsg.extend_from_slice(&progname);
    emit_stderr(sys, &format_ul_warn(program_name, &emsg, errno));
    1
}
