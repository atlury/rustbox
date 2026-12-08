// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{format_ul_version, format_ul_warn};
use rustbox_core::zlib_cramfs::{TerminfoCaps, parse_terminfo_caps, strip_tputs_delays};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

fn emit_out(sys: &mut dyn Sys, prog: &[u8], data: &[u8]) -> i32 {
    match write_stdout_checked(sys, prog, data, 1) {
        Ok(()) => 0,
        Err(rc) => rc,
    }
}

const NORMAL: u8 = 0x00;
const ALTCHARSET: u8 = 0x01;
const SUPERSC: u8 = 0x02;
const SUBSCRIPT: u8 = 0x04;
const UNDERL: u8 = 0x08;
const BOLD: u8 = 0x10;

#[derive(Clone, Default)]
struct Cell {
    ch: u8,
    mode: u8,
}

fn format_help(prog: &[u8]) -> Vec<u8> {
    let p = String::from_utf8_lossy(prog);
    format!(
        "\nUsage:\n {p} [options] [<file> ...]\n\nDo underlining.\n\nOptions:\n -t, -T, --terminal TERMINAL  override the TERM environment variable\n -i, --indicated              underlining is indicated via a separate line\n -h, --help                   display this help\n -V, --version                display version\n\nFor more details see ul(1).\n"
    )
    .into_bytes()
}

fn load_terminfo(sys: &dyn Sys, term: &[u8]) -> Option<TerminfoCaps> {
    if term.is_empty()
        || term == b"."
        || term == b".."
        || term.starts_with(b".")
        || term.iter().any(|&b| b == b'/' || b == 0)
    {
        return None;
    }
    let first = *term.first()?;
    let mut dirs: Vec<Vec<u8>> = Vec::new();
    if let Some(ti) = sys.env_var(b"TERMINFO") {
        if !ti.is_empty() {
            dirs.push(ti);
        }
    }
    dirs.push(b"/etc/terminfo".to_vec());
    dirs.push(b"/lib/terminfo".to_vec());
    dirs.push(b"/usr/share/terminfo".to_vec());
    dirs.push(b"/usr/lib/terminfo".to_vec());
    for base in dirs {
        let mut p1 = base.clone();
        p1.push(b'/');
        p1.push(first);
        p1.push(b'/');
        p1.extend_from_slice(term);
        if let Ok(bytes) = sys.read_file(&p1) {
            if let Some(c) = parse_terminfo_caps(&bytes) {
                return Some(c);
            }
        }
        let hex_sub = format!("/{:02x}/", first);
        let mut p2 = base;
        p2.extend_from_slice(hex_sub.as_bytes());
        p2.extend_from_slice(term);
        if let Ok(bytes) = sys.read_file(&p2) {
            if let Some(c) = parse_terminfo_caps(&bytes) {
                return Some(c);
            }
        }
    }
    None
}

fn set_mode(newmode: u8, curmode: u8, caps: &TerminfoCaps, out: &mut Vec<u8>) -> u8 {
    if newmode == curmode {
        return curmode;
    }
    // Exit active modes first cleanly
    if curmode != NORMAL {
        if (curmode & UNDERL) != 0 && (newmode & UNDERL) == 0 {
            if let Some(rmul) = &caps.rmul {
                out.extend_from_slice(&strip_tputs_delays(rmul));
            } else if let Some(sgr0) = &caps.sgr0 {
                out.extend_from_slice(&strip_tputs_delays(sgr0));
                return set_mode(newmode, NORMAL, caps, out);
            }
        }
        if (curmode & BOLD) != 0 && (newmode & BOLD) == 0 {
            if let Some(sgr0) = &caps.sgr0 {
                out.extend_from_slice(&strip_tputs_delays(sgr0));
                if (newmode & UNDERL) != 0 {
                    if let Some(smul) = &caps.smul {
                        out.extend_from_slice(&strip_tputs_delays(smul));
                    }
                }
                return newmode;
            }
        }
    }
    if (newmode & BOLD) != 0 && (curmode & BOLD) == 0 {
        if let Some(bold) = &caps.bold {
            out.extend_from_slice(&strip_tputs_delays(bold));
        } else if let Some(smso) = &caps.smso {
            out.extend_from_slice(&strip_tputs_delays(smso));
        }
    }
    if (newmode & UNDERL) != 0 && (curmode & UNDERL) == 0 {
        if let Some(smul) = &caps.smul {
            out.extend_from_slice(&strip_tputs_delays(smul));
        }
    }
    newmode
}

fn flush_line(line: &mut Vec<Cell>, indicated: bool, caps: &TerminfoCaps, out: &mut Vec<u8>) {
    let mut len = line.len();
    while len > 0 && line[len - 1].ch == 0 {
        len -= 1;
    }
    if indicated {
        let mut has_mark = false;
        for c in &line[..len] {
            let ch = if c.ch == 0 { b' ' } else { c.ch };
            out.push(ch);
            if c.mode != 0 {
                has_mark = true;
            }
        }
        out.push(b'\n');
        if has_mark {
            let mut ind = Vec::with_capacity(len);
            for c in &line[..len] {
                let m = if (c.mode & BOLD) != 0 {
                    b'!'
                } else if (c.mode & UNDERL) != 0 {
                    b'_'
                } else if (c.mode & SUPERSC) != 0 {
                    b'^'
                } else if (c.mode & SUBSCRIPT) != 0 {
                    b'v'
                } else {
                    b' '
                };
                ind.push(m);
            }
            while ind.last() == Some(&b' ') {
                ind.pop();
            }
            out.extend_from_slice(&ind);
            out.push(b'\n');
        }
    } else if caps.over_strike || (caps.smul.is_none() && caps.uc.is_some()) {
        for c in &line[..len] {
            let ch = if c.ch == 0 { b' ' } else { c.ch };
            if (c.mode & UNDERL) != 0 && caps.over_strike {
                out.push(b'_');
                if let Some(cub1) = &caps.cub1 {
                    out.extend_from_slice(&strip_tputs_delays(cub1));
                } else {
                    out.push(0x08);
                }
            }
            out.push(ch);
        }
        out.push(b'\n');
    } else {
        let mut curmode = NORMAL;
        for c in &line[..len] {
            let target_mode = if c.ch == 0 { NORMAL } else { c.mode };
            curmode = set_mode(target_mode, curmode, caps, out);
            out.push(if c.ch == 0 { b' ' } else { c.ch });
        }
        let _ = set_mode(NORMAL, curmode, caps, out);
        out.push(b'\n');
    }
    line.clear();
}

fn process_bytes(input: &[u8], indicated: bool, caps: &TerminfoCaps, out: &mut Vec<u8>) {
    let mut line: Vec<Cell> = Vec::new();
    let mut col = 0usize;
    let mut i = 0usize;
    let mut mode = NORMAL;
    while i < input.len() {
        let b = input[i];
        match b {
            0x08 => {
                // Backspace
                col = col.saturating_sub(1);
                i += 1;
            }
            b'\t' => {
                col = (col + 8) & !7;
                i += 1;
            }
            b'\r' => {
                col = 0;
                i += 1;
            }
            b'\n' => {
                flush_line(&mut line, indicated, caps, out);
                col = 0;
                mode = NORMAL;
                i += 1;
            }
            0x1b => {
                if i + 1 < input.len() {
                    let next = input[i + 1];
                    match next {
                        b'7' | b'8' | b'9' => {
                            i += 2;
                            continue;
                        }
                        b'[' => {
                            let mut j = i + 2;
                            while j < input.len() && !(0x40..=0x7e).contains(&input[j]) {
                                j += 1;
                            }
                            if j < input.len() {
                                i = j + 1;
                                continue;
                            }
                        }
                        _ => {}
                    }
                }
                i += 1;
            }
            0x0e => {
                mode |= ALTCHARSET;
                i += 1;
            }
            0x0f => {
                mode &= !ALTCHARSET;
                i += 1;
            }
            _ => {
                if col >= line.len() {
                    line.resize(col + 1, Cell::default());
                }
                let cell = &mut line[col];
                if cell.ch == 0 || cell.ch == b' ' {
                    cell.ch = b;
                    cell.mode = mode;
                } else if b == b'_' {
                    cell.mode |= UNDERL;
                } else if cell.ch == b'_' {
                    cell.ch = b;
                    cell.mode |= UNDERL;
                } else if cell.ch == b {
                    cell.mode |= BOLD;
                } else {
                    cell.ch = b;
                    cell.mode = mode;
                }
                col += 1;
                i += 1;
            }
        }
    }
    if !line.is_empty() {
        flush_line(&mut line, indicated, caps, out);
    }
}

fn read_all_stdin(sys: &mut dyn Sys) -> Result<Vec<u8>, i32> {
    let mut data = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match sys.read_stdin(&mut buf) {
            Ok(0) => break,
            Ok(n) => data.extend_from_slice(&buf[..n]),
            Err(4) => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(data)
}

fn read_all_file(sys: &mut dyn Sys, path: &[u8]) -> Result<Vec<u8>, i32> {
    let fd = sys.open_file_read(path)?;
    let mut data = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match sys.read_fd(fd, &mut buf) {
            Ok(0) => break,
            Ok(n) => data.extend_from_slice(&buf[..n]),
            Err(4) => continue,
            Err(e) => {
                let _ = sys.close_fd(fd);
                return Err(e);
            }
        }
    }
    let _ = sys.close_fd(fd);
    Ok(data)
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let prog = short_program_name(program_name);
    let specs = [
        OptSpec { long: "terminal", short: Some(b't'), arg_kind: OptArgKind::Required, val: b't' as i32 },
        OptSpec { long: "", short: Some(b'T'), arg_kind: OptArgKind::Required, val: b't' as i32 },
        OptSpec { long: "indicated", short: Some(b'i'), arg_kind: OptArgKind::None, val: b'i' as i32 },
        OptSpec { long: "help", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
        OptSpec { long: "version", short: Some(b'V'), arg_kind: OptArgKind::None, val: b'V' as i32 },
    ];

    let parsed = match parse_getopt_long(
        prog,
        args,
        &specs,
        GetoptMode::Permute,
        is_posixly_correct(sys),
        current_locale(sys),
    ) {
        Ok(p) => p,
        Err(e) => {
            emit_stderr(sys, &e.stderr);
            return 1;
        }
    };

    let mut term_override: Option<&[u8]> = None;
    let mut indicated = false;
    let files = parsed.operands;

    for ev in parsed.events {
        match ev {
            OptEvent::Help => return emit_out(sys, prog, &format_help(prog)),
            OptEvent::Version => return emit_out(sys, prog, &format_ul_version(prog)),
            OptEvent::Option { val, arg } => match val as u8 {
                b't' => term_override = arg,
                b'i' => indicated = true,
                b'h' => return emit_out(sys, prog, &format_help(prog)),
                b'V' => return emit_out(sys, prog, &format_ul_version(prog)),
                _ => {}
            },
        }
    }

    let term = term_override
        .map(|s| s.to_vec())
        .or_else(|| sys.env_var(b"TERM"))
        .unwrap_or_else(|| b"dumb".to_vec());
    let caps = load_terminfo(sys, &term).unwrap_or_default();

    let mut out = Vec::new();
    if files.is_empty() {
        let Ok(input) = read_all_stdin(sys) else {
            return 1;
        };
        process_bytes(&input, indicated, &caps, &mut out);
    } else {
        for path in files {
            let data = if path == b"-" {
                match read_all_stdin(sys) {
                    Ok(d) => d,
                    Err(_) => return 1,
                }
            } else {
                match read_all_file(sys, path) {
                    Ok(d) => d,
                    Err(e) => {
                        let m = format!("cannot open {}", String::from_utf8_lossy(path));
                        emit_stderr(sys, &format_ul_warn(prog, m.as_bytes(), e));
                        return 1;
                    }
                }
            };
            process_bytes(&data, indicated, &caps, &mut out);
        }
    }

    emit_out(sys, prog, &out)
}
