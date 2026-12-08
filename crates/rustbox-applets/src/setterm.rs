// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::util_linux::{format_ul_try_help, format_ul_version, format_ul_warnx, parse_ul_s32_or_err};
use rustbox_core::zlib_cramfs::{TerminfoCaps, parse_terminfo_caps};
use rustbox_sys::Sys;

use crate::common::{emit_stderr, write_stdout_checked};

const BLACK: i32 = 0;
const RED: i32 = 1;
const GREEN: i32 = 2;
const YELLOW: i32 = 3;
const BLUE: i32 = 4;
const MAGENTA: i32 = 5;
const CYAN: i32 = 6;
const WHITE: i32 = 7;
const GREY: i32 = 8;
const DEFAULT_COLOR: i32 = 9;

fn usage(program_name: &[u8]) -> Vec<u8> {
    let prog = core::str::from_utf8(rustbox_core::diag::short_program_name(program_name))
        .unwrap_or("setterm");
    format!(
        concat!(
            "\nUsage:\n {prog} [options]\n\n",
            "Set the attributes of a terminal.\n\n",
            "Options:\n",
            " --term <terminal_name>        override TERM environment variable\n",
            " --reset                       reset terminal to power-on state\n",
            " --resize                      reset terminal rows and columns\n",
            " --initialize                  display init string, and use default settings\n",
            " --default                     use default terminal settings\n",
            " --store                       save current terminal settings as default\n\n",
            " --cursor on|off               display cursor\n",
            " --repeat on|off               keyboard repeat\n",
            " --appcursorkeys on|off        cursor key application mode\n",
            " --linewrap on|off             continue on a new line when a line is full\n",
            " --inversescreen on|off        swap colors for the whole screen\n\n",
            " --msg on|off                  send kernel messages to console\n",
            " --msglevel <0-8>              kernel console log level\n\n",
            " --foreground default|<color>  set foreground color\n",
            " --background default|<color>  set background color\n",
            " --ulcolor [bright] <color>    set underlined text color\n",
            " --hbcolor [bright] <color>    set half-bright text color\n",
            "        <color>: black blue cyan green grey magenta red white yellow\n\n",
            " --bold on|off                 bold\n",
            " --half-bright on|off          dim\n",
            " --blink on|off                blink\n",
            " --underline on|off            underline\n",
            " --reverse  on|off             swap foreground and background colors\n\n",
            " --clear[=<all|rest>]          clear screen and set cursor position\n",
            " --tabs[=<number>...]          set these tab stop positions, or show them\n",
            " --clrtabs[=<number>...]       clear these tab stop positions, or all\n",
            " --regtabs[=1-160]             set a regular tab stop interval\n",
            " --blank[=0-60|force|poke]     set time of inactivity before screen blanks\n\n",
            " --dump[=<number>]             write vcsa<number> console dump to file\n",
            " --append <number>             append vcsa<number> console dump to file\n",
            " --file <filename>             name of the dump file\n\n",
            " --powersave on|vsync|hsync|powerdown|off\n",
            "                               set vesa powersaving features\n",
            " --powerdown[=<0-60>]          set vesa powerdown interval in minutes\n\n",
            " --blength[=<0-2000>]          duration of the bell in milliseconds\n",
            " --bfreq[=<number>]            bell frequency in Hertz\n\n",
            " --help                        display this help\n",
            " --version                     display version\n\n",
            "For more details see setterm(1).\n"
        ),
        prog = prog
    )
    .into_bytes()
}

fn parse_switch(arg: &[u8]) -> Option<bool> {
    match arg {
        b"on" => Some(true),
        b"off" => Some(false),
        _ => None,
    }
}

fn parse_color_name(arg: &[u8]) -> Option<i32> {
    if let Ok(n) = core::str::from_utf8(arg).unwrap_or("").parse::<i32>() {
        if (0..=8).contains(&n) {
            return Some(n);
        }
    }
    match arg {
        b"black" => Some(BLACK),
        b"blue" => Some(BLUE),
        b"cyan" => Some(CYAN),
        b"green" => Some(GREEN),
        b"grey" => Some(GREY),
        b"magenta" => Some(MAGENTA),
        b"red" => Some(RED),
        b"white" => Some(WHITE),
        b"yellow" => Some(YELLOW),
        _ => None,
    }
}

fn parse_febg_color(program_name: &[u8], arg: &[u8]) -> Result<i32, Vec<u8>> {
    if arg == b"default" {
        return Ok(DEFAULT_COLOR);
    }
    match parse_color_name(arg) {
        Some(c) => Ok(c),
        None => {
            let s = core::str::from_utf8(arg).unwrap_or("");
            Err(format_ul_warnx(program_name, format!("argument error: '{s}'").as_bytes()))
        }
    }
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

    for dir in dirs {
        let mut p1 = dir.clone();
        p1.push(b'/');
        p1.push(first);
        p1.push(b'/');
        p1.extend_from_slice(term);
        if let Ok(data) = sys.read_file(&p1) {
            if let Some(caps) = parse_terminfo_caps(&data) {
                return Some(caps);
            }
        }
        let mut p2 = dir;
        p2.extend_from_slice(format!("/{:02x}/", first).as_bytes());
        p2.extend_from_slice(term);
        if let Ok(data) = sys.read_file(&p2) {
            if let Some(caps) = parse_terminfo_caps(&data) {
                return Some(caps);
            }
        }
    }
    None
}

fn vc_csi_color(color: i32) -> i32 {
    match color {
        BLACK => 0,
        RED => 1,
        GREEN => 2,
        YELLOW => 3,
        BLUE => 4,
        MAGENTA => 5,
        CYAN => 6,
        WHITE => 7,
        _ => color,
    }
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if args.is_empty() {
        emit_stderr(sys, &format_ul_warnx(program_name, b"bad usage"));
        emit_stderr(sys, &format_ul_try_help(program_name));
        return 1;
    }

    let mut term_name: Option<Vec<u8>> = None;
    let mut opt_reset = false;
    let mut opt_initialize = false;
    let mut opt_default = false;
    let mut opt_store = false;
    let mut opt_cursor: Option<bool> = None;
    let mut opt_repeat: Option<bool> = None;
    let mut opt_appck: Option<bool> = None;
    let mut opt_linewrap: Option<bool> = None;
    let mut opt_invscreen: Option<bool> = None;
    let mut opt_bold: Option<bool> = None;
    let mut opt_halfbright: Option<bool> = None;
    let mut opt_blink: Option<bool> = None;
    let mut opt_reverse: Option<bool> = None;
    let mut opt_underline: Option<bool> = None;
    let mut opt_fg: Option<i32> = None;
    let mut opt_bg: Option<i32> = None;
    let mut opt_clear: Option<bool> = None;
    let mut opt_msg: Option<bool> = None;
    let mut opt_msglevel: Option<i32> = None;
    let mut opt_blank: Option<i32> = None;
    let mut opt_powersave: Option<i32> = None;
    let mut opt_powerdown: Option<i32> = None;
    let mut opt_blength: Option<i32> = None;
    let mut opt_bfreq: Option<i32> = None;
    let mut opt_tabs: Option<Vec<i32>> = None;
    let mut opt_clrtabs: Option<Vec<i32>> = None;
    let mut opt_regtabs: Option<i32> = None;

    let mut i = 0usize;
    while i < args.len() {
        let a = args[i];
        let name_part = if let Some(rest) = a.strip_prefix(b"--") {
            rest
        } else if let Some(rest) = a.strip_prefix(b"-") {
            rest
        } else {
            let s = core::str::from_utf8(a).unwrap_or("");
            emit_stderr(sys, &format_ul_warnx(program_name, format!("unrecognized option '{s}'").as_bytes()));
            emit_stderr(sys, &format_ul_try_help(program_name));
            return 1;
        };

        let (opt, eq_val) = if let Some(pos) = name_part.iter().position(|&b| b == b'=') {
            (&name_part[..pos], Some(&name_part[pos + 1..]))
        } else {
            (name_part, None)
        };

        let mut next_req = || -> Result<&[u8], ()> {
            if let Some(v) = eq_val {
                Ok(v)
            } else if i + 1 < args.len() {
                i += 1;
                Ok(args[i])
            } else {
                let os = core::str::from_utf8(opt).unwrap_or("");
                emit_stderr(sys, &format_ul_warnx(program_name, format!("option '--{os}' requires an argument").as_bytes()));
                emit_stderr(sys, &format_ul_try_help(program_name));
                Err(())
            }
        };

        match opt {
            b"help" => {
                return if write_stdout_checked(sys, program_name, &usage(program_name), 1).is_err() { 1 } else { 0 };
            }
            b"version" => {
                let ver = format_ul_version(program_name);
                return if write_stdout_checked(sys, program_name, &ver, 1).is_err() { 1 } else { 0 };
            }
            b"term" => {
                let Ok(v) = next_req() else { return 1 };
                term_name = Some(v.to_vec());
            }
            b"reset" => opt_reset = true,
            b"resize" => {}
            b"initialize" => opt_initialize = true,
            b"default" => {
                if opt_store {
                    emit_stderr(sys, &format_ul_warnx(program_name, b"options --default and --store are mutually exclusive"));
                    return 1;
                }
                opt_default = true;
            }
            b"store" => {
                if opt_default {
                    emit_stderr(sys, &format_ul_warnx(program_name, b"options --default and --store are mutually exclusive"));
                    return 1;
                }
                opt_store = true;
            }
            b"cursor" => {
                let Ok(v) = next_req() else { return 1 };
                let Some(b) = parse_switch(v) else {
                    emit_stderr(sys, &format_ul_warnx(program_name, b"argument error"));
                    return 1;
                };
                opt_cursor = Some(b);
            }
            b"repeat" => {
                let Ok(v) = next_req() else { return 1 };
                let Some(b) = parse_switch(v) else {
                    emit_stderr(sys, &format_ul_warnx(program_name, b"argument error"));
                    return 1;
                };
                opt_repeat = Some(b);
            }
            b"appcursorkeys" => {
                let Ok(v) = next_req() else { return 1 };
                let Some(b) = parse_switch(v) else {
                    emit_stderr(sys, &format_ul_warnx(program_name, b"argument error"));
                    return 1;
                };
                opt_appck = Some(b);
            }
            b"linewrap" => {
                let Ok(v) = next_req() else { return 1 };
                let Some(b) = parse_switch(v) else {
                    emit_stderr(sys, &format_ul_warnx(program_name, b"argument error"));
                    return 1;
                };
                opt_linewrap = Some(b);
            }
            b"inversescreen" => {
                let Ok(v) = next_req() else { return 1 };
                let Some(b) = parse_switch(v) else {
                    emit_stderr(sys, &format_ul_warnx(program_name, b"argument error"));
                    return 1;
                };
                opt_invscreen = Some(b);
            }
            b"bold" => {
                let Ok(v) = next_req() else { return 1 };
                let Some(b) = parse_switch(v) else {
                    emit_stderr(sys, &format_ul_warnx(program_name, b"argument error"));
                    return 1;
                };
                opt_bold = Some(b);
            }
            b"half-bright" => {
                let Ok(v) = next_req() else { return 1 };
                let Some(b) = parse_switch(v) else {
                    emit_stderr(sys, &format_ul_warnx(program_name, b"argument error"));
                    return 1;
                };
                opt_halfbright = Some(b);
            }
            b"blink" => {
                let Ok(v) = next_req() else { return 1 };
                let Some(b) = parse_switch(v) else {
                    emit_stderr(sys, &format_ul_warnx(program_name, b"argument error"));
                    return 1;
                };
                opt_blink = Some(b);
            }
            b"reverse" => {
                let Ok(v) = next_req() else { return 1 };
                let Some(b) = parse_switch(v) else {
                    emit_stderr(sys, &format_ul_warnx(program_name, b"argument error"));
                    return 1;
                };
                opt_reverse = Some(b);
            }
            b"underline" => {
                let Ok(v) = next_req() else { return 1 };
                let Some(b) = parse_switch(v) else {
                    emit_stderr(sys, &format_ul_warnx(program_name, b"argument error"));
                    return 1;
                };
                opt_underline = Some(b);
            }
            b"foreground" => {
                let Ok(v) = next_req() else { return 1 };
                match parse_febg_color(program_name, v) {
                    Ok(c) => opt_fg = Some(c),
                    Err(e) => { emit_stderr(sys, &e); return 1; }
                }
            }
            b"background" => {
                let Ok(v) = next_req() else { return 1 };
                match parse_febg_color(program_name, v) {
                    Ok(c) => opt_bg = Some(c),
                    Err(e) => { emit_stderr(sys, &e); return 1; }
                }
            }
            b"ulcolor" | b"hbcolor" => {
                let Ok(v) = next_req() else { return 1 };
                if v == b"bright" {
                    let Ok(_) = next_req() else { return 1 };
                }
            }
            b"clear" => {
                if let Some(v) = eq_val {
                    opt_clear = Some(v == b"all");
                } else if i + 1 < args.len() && !args[i + 1].starts_with(b"-") {
                    i += 1;
                    opt_clear = Some(args[i] == b"all");
                } else {
                    opt_clear = Some(true);
                }
            }
            b"tabs" => {
                let mut ts = Vec::new();
                if let Some(v) = eq_val {
                    if let Ok(n) = parse_ul_s32_or_err(program_name, v, b"argument error") { ts.push(n); }
                }
                while i + 1 < args.len() && !args[i + 1].starts_with(b"-") {
                    i += 1;
                    match parse_ul_s32_or_err(program_name, args[i], b"argument error") {
                        Ok(n) => ts.push(n),
                        Err(e) => { emit_stderr(sys, &e); return 1; }
                    }
                }
                opt_tabs = Some(ts);
            }
            b"clrtabs" => {
                let mut ts = Vec::new();
                while i + 1 < args.len() && !args[i + 1].starts_with(b"-") {
                    i += 1;
                    match parse_ul_s32_or_err(program_name, args[i], b"argument error") {
                        Ok(n) => ts.push(n),
                        Err(e) => { emit_stderr(sys, &e); return 1; }
                    }
                }
                opt_clrtabs = Some(ts);
            }
            b"regtabs" => {
                let v = if let Some(ev) = eq_val {
                    Some(ev)
                } else if i + 1 < args.len() && !args[i + 1].starts_with(b"-") {
                    i += 1;
                    Some(args[i])
                } else {
                    None
                };
                opt_regtabs = Some(if let Some(s) = v {
                    match parse_ul_s32_or_err(program_name, s, b"argument error") {
                        Ok(n) if (1..=160).contains(&n) => n,
                        _ => { emit_stderr(sys, &format_ul_warnx(program_name, b"argument error")); return 1; }
                    }
                } else {
                    8
                });
            }
            b"blank" => {
                let v = if let Some(ev) = eq_val {
                    Some(ev)
                } else if i + 1 < args.len() && !args[i + 1].starts_with(b"-") {
                    i += 1;
                    Some(args[i])
                } else {
                    None
                };
                match v {
                    None | Some(b"force") => opt_blank = Some(-1),
                    Some(b"poke") => opt_blank = Some(-2),
                    Some(s) => match parse_ul_s32_or_err(program_name, s, b"argument error") {
                        Ok(n) if (0..=60).contains(&n) => opt_blank = Some(n),
                        _ => { emit_stderr(sys, &format_ul_warnx(program_name, b"argument error")); return 1; }
                    }
                }
            }
            b"msg" => {
                let Ok(v) = next_req() else { return 1 };
                let Some(b) = parse_switch(v) else {
                    emit_stderr(sys, &format_ul_warnx(program_name, b"argument error"));
                    return 1;
                };
                opt_msg = Some(b);
            }
            b"msglevel" => {
                let Ok(v) = next_req() else { return 1 };
                match parse_ul_s32_or_err(program_name, v, b"argument error") {
                    Ok(n) if (0..=8).contains(&n) => opt_msglevel = Some(n),
                    _ => { emit_stderr(sys, &format_ul_warnx(program_name, b"argument error")); return 1; }
                }
            }
            b"powersave" => {
                let Ok(v) = next_req() else { return 1 };
                opt_powersave = Some(match v {
                    b"off" => 0,
                    b"vsync" | b"on" => 1,
                    b"hsync" => 2,
                    b"powerdown" => 3,
                    _ => { emit_stderr(sys, &format_ul_warnx(program_name, b"argument error")); return 1; }
                });
            }
            b"powerdown" => {
                let v = if let Some(ev) = eq_val {
                    Some(ev)
                } else if i + 1 < args.len() && !args[i + 1].starts_with(b"-") {
                    i += 1;
                    Some(args[i])
                } else {
                    None
                };
                opt_powerdown = Some(if let Some(s) = v {
                    match parse_ul_s32_or_err(program_name, s, b"argument error") {
                        Ok(n) if (0..=60).contains(&n) => n,
                        _ => { emit_stderr(sys, &format_ul_warnx(program_name, b"argument error")); return 1; }
                    }
                } else {
                    0
                });
            }
            b"blength" => {
                let v = if let Some(ev) = eq_val {
                    Some(ev)
                } else if i + 1 < args.len() && !args[i + 1].starts_with(b"-") {
                    i += 1;
                    Some(args[i])
                } else {
                    None
                };
                opt_blength = Some(if let Some(s) = v {
                    match parse_ul_s32_or_err(program_name, s, b"argument error") {
                        Ok(n) if (0..=2000).contains(&n) => n,
                        _ => { emit_stderr(sys, &format_ul_warnx(program_name, b"argument error")); return 1; }
                    }
                } else {
                    0
                });
            }
            b"bfreq" => {
                let v = if let Some(ev) = eq_val {
                    Some(ev)
                } else if i + 1 < args.len() && !args[i + 1].starts_with(b"-") {
                    i += 1;
                    Some(args[i])
                } else {
                    None
                };
                opt_bfreq = Some(if let Some(s) = v {
                    match parse_ul_s32_or_err(program_name, s, b"argument error") {
                        Ok(n) => n,
                        Err(e) => { emit_stderr(sys, &e); return 1; }
                    }
                } else {
                    0
                });
            }
            b"dump" | b"append" | b"file" => {
                let _ = next_req();
            }
            _ => {
                let s = core::str::from_utf8(a).unwrap_or("");
                emit_stderr(sys, &format_ul_warnx(program_name, format!("unrecognized option '{s}'").as_bytes()));
                emit_stderr(sys, &format_ul_try_help(program_name));
                return 1;
            }
        }
        i += 1;
    }

    let term = match term_name {
        Some(t) => t,
        None => match sys.env_var(b"TERM") {
            Some(t) => t,
            None => {
                emit_stderr(sys, &format_ul_warnx(program_name, b"$TERM is not defined."));
                return 1;
            }
        },
    };

    let caps = load_terminfo(sys, &term);
    let vcterm = term.starts_with(b"con") || term.starts_with(b"linux");
    let mut out = Vec::new();

    if opt_reset {
        if let Some(ref c) = caps {
            if let Some(ref s) = c.rs1 { out.extend_from_slice(s); }
        }
    }
    if opt_initialize {
        if let Some(ref c) = caps {
            if let Some(ref s) = c.is2 { out.extend_from_slice(s); }
        }
    }
    if let Some(on) = opt_cursor {
        if let Some(ref c) = caps {
            let cap = if on { &c.cnorm } else { &c.civis };
            if let Some(s) = cap { out.extend_from_slice(s); }
        }
    }
    if let Some(on) = opt_linewrap {
        out.extend_from_slice(if on { b"\x1b[?7h" } else { b"\x1b[?7l" });
    }
    if let Some(on) = opt_repeat {
        if vcterm { out.extend_from_slice(if on { b"\x1b[?8h" } else { b"\x1b[?8l" }); }
    }
    if let Some(on) = opt_appck {
        if vcterm { out.extend_from_slice(if on { b"\x1b[?1h" } else { b"\x1b[?1l" }); }
    }
    if opt_default {
        if vcterm {
            out.extend_from_slice(b"\x1b[0m");
        } else if let Some(ref c) = caps {
            if let Some(ref s) = c.sgr0 { out.extend_from_slice(s); }
        }
    }
    if let Some(c) = opt_fg {
        if vcterm { out.extend_from_slice(format!("\x1b[3{}m", vc_csi_color(c)).as_bytes()); }
    }
    if let Some(c) = opt_bg {
        if vcterm { out.extend_from_slice(format!("\x1b[4{}m", vc_csi_color(c)).as_bytes()); }
    }
    if let Some(on) = opt_invscreen {
        if vcterm { out.extend_from_slice(if on { b"\x1b[?5h" } else { b"\x1b[?5l" }); }
    }
    if let Some(on) = opt_bold {
        if on {
            if let Some(ref c) = caps {
                if let Some(ref s) = c.bold { out.extend_from_slice(s); }
            }
        } else if vcterm {
            out.extend_from_slice(b"\x1b[22m");
        } else if let Some(ref c) = caps {
            if let Some(ref s) = c.sgr0 { out.extend_from_slice(s); }
        }
    }
    if let Some(on) = opt_halfbright {
        if on {
            if let Some(ref c) = caps {
                if let Some(ref s) = c.dim { out.extend_from_slice(s); }
            }
        } else if vcterm {
            out.extend_from_slice(b"\x1b[22m");
        }
    }
    if let Some(on) = opt_blink {
        if on {
            if let Some(ref c) = caps {
                if let Some(ref s) = c.blink { out.extend_from_slice(s); }
            }
        } else if vcterm {
            out.extend_from_slice(b"\x1b[25m");
        }
    }
    if let Some(on) = opt_reverse {
        if on {
            if let Some(ref c) = caps {
                if let Some(ref s) = c.rev { out.extend_from_slice(s); }
            }
        } else if vcterm {
            out.extend_from_slice(b"\x1b[27m");
        }
    }
    if let Some(on) = opt_underline {
        if on {
            if let Some(ref c) = caps {
                if let Some(ref s) = c.smul { out.extend_from_slice(s); }
            }
        } else if let Some(ref c) = caps {
            if let Some(ref s) = c.rmul { out.extend_from_slice(s); }
        }
    }
    if opt_store && vcterm {
        out.extend_from_slice(b"\x1b[8]");
    }
    if let Some(all) = opt_clear {
        if let Some(ref c) = caps {
            if all {
                if let Some(ref s) = c.clear { out.extend_from_slice(s); }
            } else if let Some(ref s) = c.ed {
                out.extend_from_slice(s);
            }
        }
    }
    if let Some(on) = opt_msg {
        let _ = sys.klogctl_call(if on { 7 } else { 6 }, 0);
    }
    if let Some(lvl) = opt_msglevel {
        let _ = sys.klogctl_call(8, lvl);
    }
    if let Some(b) = opt_blank {
        if vcterm {
            if b >= 0 {
                out.extend_from_slice(format!("\x1b[9;{b}]").as_bytes());
            } else if b == -1 {
                let mut arg = [10u8, 0u8];
                let _ = sys.tioclinux_ioctl(0, &mut arg);
            } else {
                let mut arg = [11u8, 0u8];
                let _ = sys.tioclinux_ioctl(0, &mut arg);
            }
        }
    }
    if let Some(ps) = opt_powersave {
        if vcterm {
            if ps == 0 {
                let mut arg = [10u8, 0u8];
                let _ = sys.tioclinux_ioctl(0, &mut arg);
            }
            out.extend_from_slice(format!("\x1b[14;{ps}]").as_bytes());
        }
    }
    if let Some(pd) = opt_powerdown {
        if vcterm { out.extend_from_slice(format!("\x1b[14;{pd}]").as_bytes()); }
    }
    if let Some(bl) = opt_blength {
        if vcterm { out.extend_from_slice(format!("\x1b[11;{bl}]").as_bytes()); }
    }
    if let Some(bf) = opt_bfreq {
        if vcterm { out.extend_from_slice(format!("\x1b[10;{bf}]").as_bytes()); }
    }
    let _ = (opt_tabs, opt_clrtabs, opt_regtabs);

    if write_stdout_checked(sys, program_name, &out, 1).is_err() { 1 } else { 0 }
}
