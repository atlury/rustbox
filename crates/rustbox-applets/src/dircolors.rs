// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info, append_try_help,
    format_error, format_extra_operand, format_version,
};
use rustbox_core::fnmatch_glob::fnmatch_noflags;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::locale::LocaleKind;
use rustbox_core::path::base_name;
use rustbox_core::quote::quote_shell_escape;
use rustbox_sys::Sys;

use crate::common::{
    current_locale, emit_stderr, is_posixly_correct, read_input_or_stdin, write_stdout_checked,
};
use crate::dircolors_db::G_LINES;

const PRINT_LS_COLORS_VAL: i32 = 256;

const SPECS: [OptSpec<'static>; 6] = [
    OptSpec { long: "bourne-shell", short: Some(b'b'), arg_kind: OptArgKind::None, val: b'b' as i32 },
    OptSpec { long: "sh", short: Some(b'b'), arg_kind: OptArgKind::None, val: b'b' as i32 },
    OptSpec { long: "csh", short: Some(b'c'), arg_kind: OptArgKind::None, val: b'c' as i32 },
    OptSpec { long: "c-shell", short: Some(b'c'), arg_kind: OptArgKind::None, val: b'c' as i32 },
    OptSpec { long: "print-database", short: Some(b'p'), arg_kind: OptArgKind::None, val: b'p' as i32 },
    OptSpec { long: "print-ls-colors", short: None, arg_kind: OptArgKind::None, val: PRINT_LS_COLORS_VAL },
];

const SLACK_AND_LS: &[(&[u8], &[u8])] = &[
    (b"NORMAL", b"no"),
    (b"NORM", b"no"),
    (b"FILE", b"fi"),
    (b"RESET", b"rs"),
    (b"DIR", b"di"),
    (b"LNK", b"ln"),
    (b"LINK", b"ln"),
    (b"SYMLINK", b"ln"),
    (b"ORPHAN", b"or"),
    (b"MISSING", b"mi"),
    (b"FIFO", b"pi"),
    (b"PIPE", b"pi"),
    (b"SOCK", b"so"),
    (b"BLK", b"bd"),
    (b"BLOCK", b"bd"),
    (b"CHR", b"cd"),
    (b"CHAR", b"cd"),
    (b"DOOR", b"do"),
    (b"EXEC", b"ex"),
    (b"LEFT", b"lc"),
    (b"LEFTCODE", b"lc"),
    (b"RIGHT", b"rc"),
    (b"RIGHTCODE", b"rc"),
    (b"END", b"ec"),
    (b"ENDCODE", b"ec"),
    (b"SUID", b"su"),
    (b"SETUID", b"su"),
    (b"SGID", b"sg"),
    (b"SETGID", b"sg"),
    (b"STICKY", b"st"),
    (b"OTHER_WRITABLE", b"ow"),
    (b"OWR", b"ow"),
    (b"STICKY_OTHER_WRITABLE", b"tw"),
    (b"OWT", b"tw"),
    (b"CAPABILITY", b"ca"),
    (b"MULTIHARDLINK", b"mh"),
    (b"CLRTOEOL", b"cl"),
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum ShellSyntax {
    Bourne,
    Csh,
    Unknown,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ParseState {
    TermNo,
    TermYes,
    TermSure,
    Global,
}

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " [OPTION]... [FILE]\n",
            "Output commands to set the LS_COLORS environment variable.\n\n",
            "Determine format of output:\n",
            "  -b, --sh, --bourne-shell\n",
            "         output Bourne shell code to set LS_COLORS\n",
            "  -c, --csh, --c-shell\n",
            "         output C shell code to set LS_COLORS\n",
            "  -p, --print-database\n",
            "         output defaults\n",
            "      --print-ls-colors\n",
            "         output fully escaped colors for display\n",
        )
        .as_bytes(),
    );
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    out.extend_from_slice(
        concat!(
            "\nIf FILE is specified, read it to determine which colors to use for which\n",
            "file types and extensions.  Otherwise, a precompiled database is used.\n",
            "For details on the format of these files, run 'dircolors --print-database'.\n",
        )
        .as_bytes(),
    );
    append_ancillary_info(&mut out, "dircolors");
    out
}

fn is_c_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)
}

fn parse_config_line(mut line: &[u8]) -> (Option<&[u8]>, Option<&[u8]>) {
    if let Some(stripped) = line.strip_suffix(b"\n") {
        line = stripped;
    }
    let mut i = 0usize;
    while i < line.len() && is_c_space(line[i]) {
        i += 1;
    }
    if i >= line.len() || line[i] == b'#' {
        return (None, None);
    }
    let k_start = i;
    while i < line.len() && !is_c_space(line[i]) {
        i += 1;
    }
    let keywd = &line[k_start..i];
    if i >= line.len() {
        return (Some(keywd), None);
    }
    i += 1;
    while i < line.len() && is_c_space(line[i]) {
        i += 1;
    }
    if i >= line.len() || line[i] == b'#' {
        return (Some(keywd), None);
    }
    let arg_start = i;
    while i < line.len() && line[i] != b'#' {
        i += 1;
    }
    while i > arg_start && is_c_space(line[i - 1]) {
        i -= 1;
    }
    (Some(keywd), Some(&line[arg_start..i]))
}

fn append_quoted(out: &mut Vec<u8>, s: &[u8], print_ls_colors: bool) {
    let mut need_backslash = true;
    for &b in s {
        if !print_ls_colors {
            match b {
                b'\'' => {
                    out.extend_from_slice(b"'\\'");
                    need_backslash = true;
                }
                b'\\' | b'^' => {
                    need_backslash = !need_backslash;
                }
                b':' | b'=' => {
                    if need_backslash {
                        out.push(b'\\');
                    }
                    need_backslash = true;
                }
                _ => {
                    need_backslash = true;
                }
            }
        }
        out.push(b);
    }
}

fn append_entry(out: &mut Vec<u8>, prefix: Option<u8>, item: &[u8], arg: &[u8], print_ls_colors: bool) {
    if print_ls_colors {
        out.extend_from_slice(b"\x1b[");
        append_quoted(out, arg, true);
        out.push(b'm');
    }
    if let Some(p) = prefix {
        out.push(p);
    }
    append_quoted(out, item, print_ls_colors);
    out.push(if print_ls_colors { b'\t' } else { b'=' });
    append_quoted(out, arg, print_ls_colors);
    if print_ls_colors {
        out.extend_from_slice(b"\x1b[0m");
    }
    out.push(if print_ls_colors { b'\n' } else { b':' });
}

fn process_lines<'a, I>(
    program_name: &[u8],
    lines: I,
    filename: Option<&[u8]>,
    print_ls_colors: bool,
    locale: LocaleKind,
    sys: &mut dyn Sys,
    out: &mut Vec<u8>,
) -> bool
where
    I: Iterator<Item = &'a [u8]>,
{
    let term_env = sys.env_var(b"TERM");
    let term: &[u8] = match term_env.as_deref() {
        Some(t) if !t.is_empty() => t,
        _ => b"none",
    };
    let colorterm_env = sys.env_var(b"COLORTERM");
    let colorterm: &[u8] = colorterm_env.as_deref().unwrap_or(b"");

    let mut state = ParseState::Global;
    let mut ok = true;

    for (idx, line) in lines.enumerate() {
        let line_number = idx + 1;
        let (key_opt, arg_opt) = parse_config_line(line);
        let Some(keywd) = key_opt else {
            continue;
        };
        let qfile = filename
            .map(|f| quote_shell_escape(f, locale))
            .unwrap_or_else(|| b"<internal>".to_vec());
        let Some(arg) = arg_opt else {
            let mut msg = qfile;
            msg.extend_from_slice(format!(":{line_number}: invalid line;  missing second token").as_bytes());
            emit_stderr(sys, &format_error(program_name, None, &msg));
            ok = false;
            continue;
        };

        let mut unrecognized = false;
        if keywd.eq_ignore_ascii_case(b"TERM") {
            if state != ParseState::TermSure {
                state = if fnmatch_noflags(arg, term) {
                    ParseState::TermSure
                } else {
                    ParseState::TermNo
                };
            }
        } else if keywd.eq_ignore_ascii_case(b"COLORTERM") {
            if state != ParseState::TermSure {
                state = if fnmatch_noflags(arg, colorterm) {
                    ParseState::TermSure
                } else {
                    ParseState::TermNo
                };
            }
        } else {
            if state == ParseState::TermSure {
                state = ParseState::TermYes;
            }
            if state != ParseState::TermNo {
                if keywd[0] == b'.' {
                    append_entry(out, Some(b'*'), keywd, arg, print_ls_colors);
                } else if keywd[0] == b'*' {
                    append_entry(out, None, keywd, arg, print_ls_colors);
                } else if keywd.eq_ignore_ascii_case(b"OPTIONS")
                    || keywd.eq_ignore_ascii_case(b"COLOR")
                    || keywd.eq_ignore_ascii_case(b"EIGHTBIT")
                {
                    // Ignore slackware compatibility keywords.
                } else if let Some((_, ls_code)) = SLACK_AND_LS
                    .iter()
                    .find(|(slack, _)| slack.eq_ignore_ascii_case(keywd))
                {
                    append_entry(out, None, ls_code, arg, print_ls_colors);
                } else {
                    unrecognized = true;
                }
            } else {
                unrecognized = true;
            }
        }

        if unrecognized && (state == ParseState::TermSure || state == ParseState::TermYes) {
            let mut msg = qfile;
            msg.extend_from_slice(format!(":{line_number}: unrecognized keyword ").as_bytes());
            msg.extend_from_slice(keywd);
            emit_stderr(sys, &format_error(program_name, None, &msg));
            ok = false;
        }
    }
    ok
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

    let mut syntax = ShellSyntax::Unknown;
    let mut print_database = false;
    let mut print_ls_colors = false;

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
                let text = format_version("dircolors", &["H. Peter Anvin"]);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Option { val, .. } => match *val {
                x if x == b'b' as i32 => syntax = ShellSyntax::Bourne,
                x if x == b'c' as i32 => syntax = ShellSyntax::Csh,
                x if x == b'p' as i32 => print_database = true,
                PRINT_LS_COLORS_VAL => print_ls_colors = true,
                _ => {}
            },
        }
    }

    if (print_database || print_ls_colors) && syntax != ShellSyntax::Unknown {
        let mut msg = format_error(
            program_name,
            None,
            b"the options to output non shell syntax,\nand to select a shell syntax are mutually exclusive",
        );
        append_try_help(&mut msg, program_name);
        emit_stderr(sys, &msg);
        return 1;
    }

    if print_database && print_ls_colors {
        let mut msg = format_error(
            program_name,
            None,
            b"options --print-database and --print-ls-colors are mutually exclusive",
        );
        append_try_help(&mut msg, program_name);
        emit_stderr(sys, &msg);
        return 1;
    }

    let max_ops = usize::from(!print_database);
    if parsed.operands.len() > max_ops {
        let mut out = format_error(
            program_name,
            None,
            &{
                let _ = &format_extra_operand;
                let mut m = Vec::from(&b"extra operand "[..]);
                m.extend_from_slice(&rustbox_core::quote::quote_locale(
                    parsed.operands[max_ops],
                    locale,
                ));
                m
            },
        );
        if print_database {
            out.extend_from_slice(
                b"file operands cannot be combined with --print-database (-p)\n",
            );
        }
        append_try_help(&mut out, program_name);
        emit_stderr(sys, &out);
        return 1;
    }

    if print_database {
        let mut out = Vec::with_capacity(6000);
        for &line in G_LINES {
            out.extend_from_slice(line);
            out.push(b'\n');
        }
        return match write_stdout_checked(sys, program_name, &out, 1) {
            Ok(()) => 0,
            Err(code) => code,
        };
    }

    if syntax == ShellSyntax::Unknown && !print_ls_colors {
        let shell = sys.env_var(b"SHELL");
        syntax = match shell.as_deref() {
            Some(s) if !s.is_empty() => {
                let comp = base_name(s);
                if comp == b"csh" || comp == b"tcsh" {
                    ShellSyntax::Csh
                } else {
                    ShellSyntax::Bourne
                }
            }
            _ => {
                emit_stderr(
                    sys,
                    &format_error(
                        program_name,
                        None,
                        b"no SHELL environment variable, and no shell type option given",
                    ),
                );
                return 1;
            }
        };
    }

    let mut payload = Vec::new();
    let ok = if parsed.operands.is_empty() {
        process_lines(
            program_name,
            G_LINES.iter().copied(),
            None,
            print_ls_colors,
            locale,
            sys,
            &mut payload,
        )
    } else {
        let fname = parsed.operands[0];
        let bytes = match read_input_or_stdin(fname, sys) {
            Ok(b) => b,
            Err(errno) => {
                let q = quote_shell_escape(fname, locale);
                emit_stderr(sys, &format_error(program_name, Some(errno), &q));
                return 1;
            }
        };
        let file_lines: Vec<&[u8]> = if bytes.is_empty() {
            Vec::new()
        } else {
            let mut v: Vec<&[u8]> = bytes.split_inclusive(|&b| b == b'\n').collect();
            if let Some(last) = v.last() {
                if last.is_empty() {
                    v.pop();
                }
            }
            v
        };
        process_lines(
            program_name,
            file_lines.into_iter(),
            Some(fname),
            print_ls_colors,
            locale,
            sys,
            &mut payload,
        )
    };

    if ok {
        let mut final_out = Vec::with_capacity(payload.len() + 64);
        if !print_ls_colors {
            match syntax {
                ShellSyntax::Bourne => final_out.extend_from_slice(b"LS_COLORS='"),
                ShellSyntax::Csh => final_out.extend_from_slice(b"setenv LS_COLORS '"),
                ShellSyntax::Unknown => {}
            }
        }
        final_out.extend_from_slice(&payload);
        if !print_ls_colors {
            match syntax {
                ShellSyntax::Bourne => final_out.extend_from_slice(b"';\nexport LS_COLORS\n"),
                ShellSyntax::Csh => final_out.extend_from_slice(b"'\n"),
                ShellSyntax::Unknown => {}
            }
        }
        if let Err(code) = write_stdout_checked(sys, program_name, &final_out, 1) {
            return code;
        }
    }

    if ok { 0 } else { 1 }
}
