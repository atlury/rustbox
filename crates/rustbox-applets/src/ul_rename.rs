// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    format_ul_exclusive_err, format_ul_try_help, format_ul_version, format_ul_warn,
    format_ul_warnx,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const RENAME_EXIT_SOMEOK: i32 = 2;
const RENAME_EXIT_NOTHING: i32 = 4;
const RENAME_EXIT_UNEXPLAINED: i32 = 64;

const SPECS: [OptSpec<'static>; 9] = [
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
        long: "help",
        short: Some(b'h'),
        arg_kind: OptArgKind::None,
        val: b'h' as i32,
    },
    OptSpec {
        long: "all",
        short: Some(b'a'),
        arg_kind: OptArgKind::None,
        val: b'a' as i32,
    },
    OptSpec {
        long: "last",
        short: Some(b'l'),
        arg_kind: OptArgKind::None,
        val: b'l' as i32,
    },
    OptSpec {
        long: "no-act",
        short: Some(b'n'),
        arg_kind: OptArgKind::None,
        val: b'n' as i32,
    },
    OptSpec {
        long: "no-overwrite",
        short: Some(b'o'),
        arg_kind: OptArgKind::None,
        val: b'o' as i32,
    },
    OptSpec {
        long: "interactive",
        short: Some(b'i'),
        arg_kind: OptArgKind::None,
        val: b'i' as i32,
    },
    OptSpec {
        long: "symlink",
        short: Some(b's'),
        arg_kind: OptArgKind::None,
        val: b's' as i32,
    },
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let short = short_program_name(program_name);
    let mut out = Vec::new();
    out.extend_from_slice(b"\nUsage:\n ");
    out.extend_from_slice(short);
    out.extend_from_slice(
        b" [options] <substring> <replacement> <file>...\n\nRename files.\n\nOptions:\n -v, --verbose       explain what is being done\n -s, --symlink       act on the target of symlinks\n -n, --no-act        do not make any changes\n -a, --all           replace all occurrences\n -l, --last          replace only the last occurrence\n -o, --no-overwrite  don't overwrite existing files\n -i, --interactive   prompt before overwrite\n\n -h, --help          display this help\n -V, --version       display version\n\nFor more details see rename(1).\n",
    );
    out
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn string_replace(from: &[u8], to: &[u8], orig: &[u8], all: bool, last: bool) -> Option<Vec<u8>> {
    let search_offset = if !from.contains(&b'/') && !to.contains(&b'/') {
        match orig.iter().rposition(|&b| b == b'/') {
            Some(pos) => pos + 1,
            None => 0,
        }
    } else {
        0
    };

    let first_rel = find_bytes(&orig[search_offset..], from)?;
    let first = search_offset + first_rel;

    let mut positions = Vec::new();
    positions.push(first);
    if all || last {
        let mut p = first;
        let step = from.len().max(1);
        while p < orig.len() {
            let start = if last { p + 1 } else { p + step };
            if start > orig.len() {
                break;
            }
            let Some(rel) = find_bytes(&orig[start..], from) else {
                break;
            };
            let abs = start + rel;
            if all {
                positions.push(abs);
            } else if last {
                positions[0] = abs;
            }
            p = abs;
        }
    }

    let mut out = Vec::with_capacity(orig.len() + to.len());
    let mut cursor = 0usize;
    for pos in positions {
        out.extend_from_slice(&orig[cursor..pos]);
        out.extend_from_slice(to);
        cursor = pos + from.len();
    }
    out.extend_from_slice(&orig[cursor..]);
    Some(out)
}

fn ask_overwrite(program_name: &[u8], name: &[u8], sys: &mut dyn Sys) -> bool {
    let mut prompt = short_program_name(program_name).to_vec();
    prompt.extend_from_slice(b": overwrite `");
    prompt.extend_from_slice(name);
    prompt.extend_from_slice(b"'? ");
    let _ = sys.write_stdout(&prompt);
    let _ = sys.flush_stdout();

    let mut buf = [0u8; 1];
    let first = match sys.read_stdin(&mut buf) {
        Ok(0) | Err(_) => {
            let _ = sys.write_stdout(b"n\n");
            return false;
        }
        Ok(_) => buf[0],
    };
    if first != b'\n' {
        while let Ok(n) = sys.read_stdin(&mut buf) {
            if n == 0 || buf[0] == b'\n' {
                break;
            }
        }
    }
    matches!(first, b'y' | b'Y')
}

fn do_file(
    program_name: &[u8],
    from: &[u8],
    to: &[u8],
    s: &[u8],
    all: bool,
    last: bool,
    verbose: bool,
    noact: bool,
    mut nooverwrite: bool,
    mut interactive: bool,
    sys: &mut dyn Sys,
) -> i32 {
    let mut s = s;
    while s.len() > 1 && s.ends_with(b"/") {
        s = &s[..s.len() - 1];
    }
    if let Err(errno) = sys.faccessat_nofollow(s) {
        let mut msg = s.to_vec();
        msg.extend_from_slice(b": not accessible");
        emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
        return 2;
    }
    if let Err(errno) = sys.stat(s, false) {
        let mut msg = b"stat of ".to_vec();
        msg.extend_from_slice(s);
        msg.extend_from_slice(b" failed");
        emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
        return 2;
    }
    let Some(newname) = string_replace(from, to, s, all, last) else {
        return 0;
    };

    if (nooverwrite || interactive) && sys.stat(&newname, true).is_err() {
        nooverwrite = false;
        interactive = false;
    }

    let mut ret = 1i32;
    if nooverwrite || (interactive && (noact || !ask_overwrite(program_name, &newname, sys))) {
        if verbose {
            let mut line = b"Skipping existing file: `".to_vec();
            line.extend_from_slice(&newname);
            line.extend_from_slice(b"'\n");
            let _ = write_stdout_checked(sys, program_name, &line, 1);
        }
        ret = 0;
    } else if !noact {
        if let Err(errno) = sys.rename_noreplace(s, &newname, false) {
            let mut msg = s.to_vec();
            msg.extend_from_slice(b": rename to ");
            msg.extend_from_slice(&newname);
            msg.extend_from_slice(b" failed");
            emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
            ret = 2;
        }
    }
    if verbose && (noact || ret == 1) {
        let mut line = b"`".to_vec();
        line.extend_from_slice(s);
        line.extend_from_slice(b"' -> `");
        line.extend_from_slice(&newname);
        line.extend_from_slice(b"'\n");
        let _ = write_stdout_checked(sys, program_name, &line, 1);
    }
    ret
}

fn do_symlink(
    program_name: &[u8],
    from: &[u8],
    to: &[u8],
    s: &[u8],
    all: bool,
    last: bool,
    verbose: bool,
    noact: bool,
    mut nooverwrite: bool,
    mut interactive: bool,
    sys: &mut dyn Sys,
) -> i32 {
    let mut s = s;
    while s.len() > 1 && s.ends_with(b"/") {
        s = &s[..s.len() - 1];
    }
    if let Err(errno) = sys.faccessat_nofollow(s) {
        let mut msg = s.to_vec();
        msg.extend_from_slice(b": not accessible");
        emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
        return 2;
    }
    let st = match sys.stat(s, false) {
        Ok(st) => st,
        Err(errno) => {
            let mut msg = b"stat of ".to_vec();
            msg.extend_from_slice(s);
            msg.extend_from_slice(b" failed");
            emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
            return 2;
        }
    };
    if (st.mode & 0o170000) != 0o120000 {
        let mut msg = s.to_vec();
        msg.extend_from_slice(b": not a symbolic link");
        emit_stderr(sys, &format_ul_warnx(program_name, &msg));
        return 2;
    }
    let target = match sys.readlink(s) {
        Ok(t) => t,
        Err(errno) => {
            let mut msg = s.to_vec();
            msg.extend_from_slice(b": readlink failed");
            emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
            return 2;
        }
    };
    let Some(newname) = string_replace(from, to, &target, all, last) else {
        return 0;
    };
    if (nooverwrite || interactive) && sys.stat(&newname, false).is_err() {
        nooverwrite = false;
        interactive = false;
    }

    let mut ret = 1i32;
    if nooverwrite || (interactive && (noact || !ask_overwrite(program_name, &newname, sys))) {
        if verbose {
            let mut line = b"Skipping existing link: `".to_vec();
            line.extend_from_slice(s);
            line.extend_from_slice(b"' -> `");
            line.extend_from_slice(&target);
            line.extend_from_slice(b"'\n");
            let _ = write_stdout_checked(sys, program_name, &line, 1);
        }
        ret = 0;
    } else if !noact {
        if let Err(errno) = sys.unlink(s) {
            let mut msg = s.to_vec();
            msg.extend_from_slice(b": unlink failed");
            emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
            ret = 2;
        } else if let Err(errno) = sys.symlink(&newname, s) {
            let mut msg = s.to_vec();
            msg.extend_from_slice(b": symlinking to ");
            msg.extend_from_slice(&newname);
            msg.extend_from_slice(b" failed");
            emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
            ret = 2;
        }
    }
    if verbose && (noact || ret == 1) {
        let mut line = s.to_vec();
        line.extend_from_slice(b": `");
        line.extend_from_slice(&target);
        line.extend_from_slice(b"' -> `");
        line.extend_from_slice(&newname);
        line.extend_from_slice(b"'\n");
        let _ = write_stdout_checked(sys, program_name, &line, 1);
    }
    ret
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
    let mut last = false;
    let mut verbose = false;
    let mut noact = false;
    let mut nooverwrite = false;
    let mut interactive = false;
    let mut symlink_mode = false;
    let mut saw_a = false;
    let mut saw_l = false;
    let mut saw_i = false;
    let mut saw_o = false;

    for ev in &parsed.events {
        match *ev {
            OptEvent::Help => {
                let text = help_text(program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Version => {
                let text = format_ul_version(program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Option { val, .. } => match val {
                x if x == b'h' as i32 => {
                    let text = help_text(program_name);
                    return match write_stdout_checked(sys, program_name, &text, 1) {
                        Ok(()) => 0,
                        Err(code) => code,
                    };
                }
                x if x == b'V' as i32 => {
                    let text = format_ul_version(program_name);
                    return match write_stdout_checked(sys, program_name, &text, 1) {
                        Ok(()) => 0,
                        Err(code) => code,
                    };
                }
                x if x == b'n' as i32 => noact = true,
                x if x == b'v' as i32 => verbose = true,
                x if x == b's' as i32 => symlink_mode = true,
                x if x == b'a' as i32 => {
                    if saw_l {
                        emit_stderr(
                            sys,
                            &format_ul_exclusive_err(program_name, b"last", b"all"),
                        );
                        return 1;
                    }
                    saw_a = true;
                    all = true;
                }
                x if x == b'l' as i32 => {
                    if saw_a {
                        emit_stderr(
                            sys,
                            &format_ul_exclusive_err(program_name, b"all", b"last"),
                        );
                        return 1;
                    }
                    saw_l = true;
                    last = true;
                }
                x if x == b'i' as i32 => {
                    if saw_o {
                        emit_stderr(
                            sys,
                            &format_ul_exclusive_err(program_name, b"no-overwrite", b"interactive"),
                        );
                        return 1;
                    }
                    saw_i = true;
                    interactive = true;
                }
                x if x == b'o' as i32 => {
                    if saw_i {
                        emit_stderr(
                            sys,
                            &format_ul_exclusive_err(program_name, b"interactive", b"no-overwrite"),
                        );
                        return 1;
                    }
                    saw_o = true;
                    nooverwrite = true;
                }
                _ => {}
            },
        }
    }

    if parsed.operands.len() < 3 {
        emit_stderr(
            sys,
            &format_ul_warnx(program_name, b"not enough arguments"),
        );
        emit_stderr(sys, &format_ul_try_help(program_name));
        return 1;
    }

    let from = parsed.operands[0];
    let to = parsed.operands[1];
    if from == to {
        return RENAME_EXIT_NOTHING;
    }

    let mut ret = 0i32;
    for &file in &parsed.operands[2..] {
        ret |= if symlink_mode {
            do_symlink(
                program_name,
                from,
                to,
                file,
                all,
                last,
                verbose,
                noact,
                nooverwrite,
                interactive,
                sys,
            )
        } else {
            do_file(
                program_name,
                from,
                to,
                file,
                all,
                last,
                verbose,
                noact,
                nooverwrite,
                interactive,
                sys,
            )
        };
    }

    match ret {
        0 => RENAME_EXIT_NOTHING,
        1 => 0,
        2 => 1,
        3 => RENAME_EXIT_SOMEOK,
        _ => RENAME_EXIT_UNEXPLAINED,
    }
}
