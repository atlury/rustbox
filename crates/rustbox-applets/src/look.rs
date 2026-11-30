// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use core::cmp::Ordering;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    format_ul_try_help, format_ul_version, format_ul_warn, format_ul_warnx,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const PATH_WORDS: &[u8] = b"/usr/share/dict/words";
const PATH_WORDS_ALT: &[u8] = b"/usr/share/dict/web2";

const SPECS: [OptSpec<'static>; 6] = [
    OptSpec {
        long: "alternative",
        short: Some(b'a'),
        arg_kind: OptArgKind::None,
        val: b'a' as i32,
    },
    OptSpec {
        long: "alphanum",
        short: Some(b'd'),
        arg_kind: OptArgKind::None,
        val: b'd' as i32,
    },
    OptSpec {
        long: "ignore-case",
        short: Some(b'f'),
        arg_kind: OptArgKind::None,
        val: b'f' as i32,
    },
    OptSpec {
        long: "terminate",
        short: Some(b't'),
        arg_kind: OptArgKind::Required,
        val: b't' as i32,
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
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let short = short_program_name(program_name);
    let mut out = Vec::new();
    out.extend_from_slice(b"\nUsage:\n ");
    out.extend_from_slice(short);
    out.extend_from_slice(
        b" [options] <string> [<file>...]\n\nDisplay lines beginning with a specified string.\n\nOptions:\n -a, --alternative        use the alternative dictionary\n -d, --alphanum           compare only blanks and alphanumeric characters\n -f, --ignore-case        ignore case differences when comparing\n -t, --terminate <char>   define the string-termination character\n\n -h, --help               display this help\n -V, --version            display version\n\nFor more details see look(1).\n",
    );
    out
}

#[inline]
fn keep_alphanum_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b' ' || b == b'\t'
}

fn compare_line(data: &[u8], line_start: usize, query: &[u8], dflag: bool, fflag: bool) -> Ordering {
    let mut comparbuf = Vec::with_capacity(query.len());
    let mut idx = line_start;
    while idx < data.len() && data[idx] != b'\n' && comparbuf.len() < query.len() {
        let ch = data[idx];
        if !dflag || keep_alphanum_byte(ch) {
            comparbuf.push(ch);
        }
        idx += 1;
    }

    let cmp_len = comparbuf.len().min(query.len());
    for i in 0..cmp_len {
        let a = if fflag {
            comparbuf[i].to_ascii_lowercase()
        } else {
            comparbuf[i]
        };
        let b = if fflag {
            query[i].to_ascii_lowercase()
        } else {
            query[i]
        };
        if a != b {
            return a.cmp(&b);
        }
    }
    comparbuf.len().cmp(&query.len())
}

fn skip_past_newline(data: &[u8], mut pos: usize) -> usize {
    while pos < data.len() {
        let ch = data[pos];
        pos += 1;
        if ch == b'\n' {
            break;
        }
    }
    pos
}

fn binary_search_lines(data: &[u8], query: &[u8], dflag: bool, fflag: bool) -> usize {
    let mut front = 0usize;
    let mut back = data.len();
    let mut p = skip_past_newline(data, front + (back - front) / 2);
    while p < back && back > front {
        if compare_line(data, p, query, dflag, fflag) == Ordering::Less {
            front = p;
        } else {
            back = p;
        }
        p = skip_past_newline(data, front + (back - front) / 2);
    }
    front
}

fn linear_search_lines(data: &[u8], mut front: usize, query: &[u8], dflag: bool, fflag: bool) -> Option<usize> {
    while front < data.len() {
        match compare_line(data, front, query, dflag, fflag) {
            Ordering::Equal => return Some(front),
            Ordering::Greater => return None,
            Ordering::Less => {}
        }
        front = skip_past_newline(data, front);
    }
    None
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

    let mut file: Vec<u8> = match sys.env_var(b"WORDLIST") {
        Some(wl) if !wl.is_empty() && sys.euidaccess(&wl, 4).is_ok() => wl,
        _ => PATH_WORDS.to_vec(),
    };
    let mut dflag = false;
    let mut fflag = false;
    let mut termchar: u8 = 0;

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
            OptEvent::Option { val, arg } => match val {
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
                x if x == b'a' as i32 => file = PATH_WORDS_ALT.to_vec(),
                x if x == b'd' as i32 => dflag = true,
                x if x == b'f' as i32 => fflag = true,
                x if x == b't' as i32 => {
                    termchar = arg.and_then(|a| a.first().copied()).unwrap_or(0);
                }
                _ => {}
            },
        }
    }

    let raw_query = match parsed.operands.len() {
        2 => {
            file = parsed.operands[1].to_vec();
            parsed.operands[0]
        }
        1 => {
            dflag = true;
            fflag = true;
            parsed.operands[0]
        }
        _ => {
            emit_stderr(sys, &format_ul_warnx(program_name, b"bad usage"));
            emit_stderr(sys, &format_ul_try_help(program_name));
            return 1;
        }
    };

    let terminated = if termchar != 0 {
        match raw_query.iter().position(|&b| b == termchar) {
            Some(pos) => &raw_query[..=pos],
            None => raw_query,
        }
    } else {
        raw_query
    };

    let query: Vec<u8> = if dflag {
        terminated
            .iter()
            .copied()
            .filter(|&b| keep_alphanum_byte(b))
            .collect()
    } else {
        terminated.to_vec()
    };

    let data = match sys.read_file(&file) {
        Ok(d) => d,
        Err(errno) => {
            emit_stderr(sys, &format_ul_warn(program_name, &file, errno));
            return 1;
        }
    };

    let start = binary_search_lines(&data, &query, dflag, fflag);
    let Some(mut front) = linear_search_lines(&data, start, &query, dflag, fflag) else {
        return 1;
    };

    let mut out = Vec::new();
    while front < data.len() && compare_line(&data, front, &query, dflag, fflag) == Ordering::Equal {
        let next = skip_past_newline(&data, front);
        out.extend_from_slice(&data[front..next]);
        front = next;
    }

    match write_stdout_checked(sys, program_name, &out, 1) {
        Ok(()) => 0,
        Err(code) => code,
    }
}
