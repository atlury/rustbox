// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::fnmatch_glob::fnmatch_noflags;
use rustbox_core::util_linux::{
    format_ul_try_help, format_ul_version, format_ul_warnx, mode_file_type,
};
use rustbox_sys::Sys;

use crate::common::{CanMode, canonicalize_path, emit_stderr, write_stdout_checked};

const BIN_DIR: u8 = 1 << 1;
const MAN_DIR: u8 = 1 << 2;
const SRC_DIR: u8 = 1 << 3;
const ALL_DIRS: u8 = BIN_DIR | MAN_DIR | SRC_DIR;

const BINDIRS: [&[u8]; 44] = [
    b"/usr/bin",
    b"/usr/sbin",
    b"/bin",
    b"/sbin",
    b"/usr/lib",
    b"/usr/lib32",
    b"/usr/lib64",
    b"/etc",
    b"/usr/etc",
    b"/lib",
    b"/lib32",
    b"/lib64",
    b"/usr/games",
    b"/usr/games/bin",
    b"/usr/games/lib",
    b"/usr/emacs/etc",
    b"/usr/lib/emacs/*/etc",
    b"/usr/TeX/bin",
    b"/usr/tex/bin",
    b"/usr/interviews/bin/LINUX",
    b"/usr/X11R6/bin",
    b"/usr/X386/bin",
    b"/usr/bin/X11",
    b"/usr/X11/bin",
    b"/usr/X11R5/bin",
    b"/usr/local/bin",
    b"/usr/local/sbin",
    b"/usr/local/etc",
    b"/usr/local/lib",
    b"/usr/local/games",
    b"/usr/local/games/bin",
    b"/usr/local/emacs/etc",
    b"/usr/local/TeX/bin",
    b"/usr/local/tex/bin",
    b"/usr/local/bin/X11",
    b"/usr/contrib",
    b"/usr/hosts",
    b"/usr/include",
    b"/usr/g++-include",
    b"/usr/ucb",
    b"/usr/old",
    b"/usr/new",
    b"/usr/local",
    b"/opt/*/bin",
];

const EXTRA_BINDIRS: [&[u8]; 2] = [b"/usr/libexec", b"/usr/share"];

const MANDIRS: [&[u8]; 7] = [
    b"/usr/man/*",
    b"/usr/share/man/*",
    b"/usr/X386/man/*",
    b"/usr/X11/man/*",
    b"/usr/TeX/man/*",
    b"/usr/interviews/man/mann",
    b"/usr/share/info",
];

const SRCDIRS: [&[u8]; 6] = [
    b"/usr/src/*",
    b"/usr/src/lib/libc/*",
    b"/usr/src/lib/libc/net/*",
    b"/usr/src/ucb/pascal",
    b"/usr/src/ucb/pascal/utilities",
    b"/usr/src/undoc",
];

struct DirEntry {
    kind: u8,
    dev: u64,
    ino: u64,
    path: Vec<u8>,
}

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let short = short_program_name(program_name);
    let mut out = Vec::new();
    out.extend_from_slice(b"\nUsage:\n ");
    out.extend_from_slice(short);
    out.extend_from_slice(
        b" [options] [-BMS <dir>... -f] <name>\n\nLocate the binary, source, and manual-page files for a command.\n\nOptions:\n -b         search only for binaries\n -B <dirs>  define binaries lookup path\n -m         search only for manuals and infos\n -M <dirs>  define man and info lookup path\n -s         search only for sources\n -S <dirs>  define sources lookup path\n -f         terminate <dirs> argument list\n -u         search for unusual entries\n -g         interpret name as glob (pathnames pattern)\n -l         output effective lookup paths\n\n -h, --help     display this help\n -V, --version  display version\n\nFor more details see whereis(1).\n",
    );
    out
}

fn add_dir(ls: &mut Vec<DirEntry>, kind: u8, dir: &[u8], sys: &dyn Sys) {
    if sys.euidaccess(dir, 4).is_err() {
        return;
    }
    let Ok(st) = sys.stat(dir, true) else {
        return;
    };
    if mode_file_type(st.mode) != 0o040000 {
        return;
    }
    if ls.iter().any(|e| e.ino == st.ino && e.dev == st.dev && e.kind == kind) {
        return;
    }
    let canon = canonicalize_path(dir, CanMode::Existing, false, sys).unwrap_or_else(|_| dir.to_vec());
    ls.push(DirEntry {
        kind,
        dev: st.dev,
        ino: st.ino,
        path: canon,
    });
}

fn add_subdir(ls: &mut Vec<DirEntry>, kind: u8, pattern: &[u8], sys: &dyn Sys) {
    let Some(star) = pattern.iter().position(|&b| b == b'*') else {
        return;
    };
    let parent = &pattern[..star];
    let postfix = &pattern[star + 1..];
    let Ok(entries) = sys.read_dir(parent) else {
        return;
    };
    for (name, _) in entries {
        if name == b"." || name == b".." {
            continue;
        }
        let mut full = parent.to_vec();
        full.extend_from_slice(&name);
        full.extend_from_slice(postfix);
        add_dir(ls, kind, &full, sys);
    }
}

fn add_static(ls: &mut Vec<DirEntry>, kind: u8, dirs: &[&[u8]], sys: &dyn Sys) {
    for &d in dirs {
        if d.contains(&b'*') {
            add_subdir(ls, kind, d, sys);
        } else {
            add_dir(ls, kind, d, sys);
        }
    }
}

fn add_from_env(ls: &mut Vec<DirEntry>, var: &[u8], kind: u8, sys: &dyn Sys) {
    let Some(val) = sys.env_var(var) else {
        return;
    };
    for part in val.split(|&b| b == b':') {
        if !part.is_empty() {
            add_dir(ls, kind, part, sys);
        }
    }
}

fn filename_equal(cp: &[u8], dp: &[u8], kind: u8, use_glob: bool) -> bool {
    if use_glob {
        return fnmatch_noflags(cp, dp);
    }
    if (kind & SRC_DIR) != 0 && dp.starts_with(b"s.") && filename_equal(cp, &dp[2..], kind, false) {
        return true;
    }
    let mut trimmed = dp;
    if (kind & MAN_DIR) != 0 {
        for ext in [b".Z".as_slice(), b".gz", b".xz", b".bz2", b".zst"] {
            if let Some(rest) = trimmed.strip_suffix(ext) {
                trimmed = rest;
                break;
            }
        }
    }
    if trimmed == cp {
        return true;
    }
    if (kind & BIN_DIR) == 0 {
        if let Some(after) = trimmed.strip_prefix(cp) {
            if let Some(ext) = after.strip_prefix(b".") {
                if let Some(dot_idx) = ext.iter().position(|&b| b == b'.') {
                    return &ext[dot_idx + 1..] == b"C";
                }
                return true;
            }
        }
    }
    false
}

fn lookup(
    out: &mut Vec<u8>,
    pattern: &[u8],
    ls: &[DirEntry],
    want: u8,
    uflag: bool,
    use_glob: bool,
    sys: &dyn Sys,
) {
    let base = match pattern.iter().rposition(|&b| b == b'/') {
        Some(pos) => &pattern[pos + 1..],
        None => pattern,
    };
    if !uflag {
        out.extend_from_slice(base);
        out.push(b':');
    }
    let mut count = 0usize;
    let mut wait: Option<Vec<u8>> = None;
    for dir in ls {
        if (dir.kind & want) == 0 {
            continue;
        }
        let Ok(entries) = sys.read_dir(&dir.path) else {
            continue;
        };
        for (name, _) in entries {
            if !filename_equal(base, &name, dir.kind, use_glob) {
                continue;
            }
            let mut full = dir.path.clone();
            if !full.ends_with(b"/") {
                full.push(b'/');
            }
            full.extend_from_slice(&name);
            if uflag && count == 0 {
                wait = Some(full);
            } else if uflag && count == 1 {
                if let Some(first) = wait.take() {
                    out.extend_from_slice(base);
                    out.extend_from_slice(b": ");
                    out.extend_from_slice(&first);
                    out.push(b' ');
                    out.extend_from_slice(&full);
                }
            } else {
                out.push(b' ');
                out.extend_from_slice(&full);
            }
            count += 1;
        }
    }
    if !uflag || count > 1 {
        out.push(b'\n');
    }
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if args.is_empty() {
        emit_stderr(sys, &format_ul_warnx(program_name, b"not enough arguments"));
        emit_stderr(sys, &format_ul_try_help(program_name));
        return 1;
    }
    if args[0] == b"--help" {
        let text = help_text(program_name);
        return if write_stdout_checked(sys, program_name, &text, 1).is_ok() {
            0
        } else {
            1
        };
    }
    if args[0] == b"--version" {
        let text = format_ul_version(program_name);
        return if write_stdout_checked(sys, program_name, &text, 1).is_ok() {
            0
        } else {
            1
        };
    }

    let mut ls: Vec<DirEntry> = Vec::new();
    add_static(&mut ls, BIN_DIR, &BINDIRS[..BINDIRS.len() - 1], sys);
    add_static(&mut ls, BIN_DIR, &EXTRA_BINDIRS, sys);
    add_static(&mut ls, BIN_DIR, &BINDIRS[BINDIRS.len() - 1..], sys);
    add_from_env(&mut ls, b"PATH", BIN_DIR, sys);
    add_static(&mut ls, MAN_DIR, &MANDIRS, sys);
    add_from_env(&mut ls, b"MANPATH", MAN_DIR, sys);
    add_static(&mut ls, SRC_DIR, &SRCDIRS, sys);

    let mut want = ALL_DIRS;
    let mut want_resetable = false;
    let mut opt_f_missing = false;
    let mut uflag = false;
    let mut use_glob = false;
    let mut out = Vec::new();

    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i];
        let arg_i = i;
        if !arg.starts_with(b"-") {
            lookup(&mut out, arg, &ls, want, uflag, use_glob, sys);
            want_resetable = true;
            i += 1;
            continue;
        }
        let chars = &arg[1..];
        let mut cpos = 0usize;
        while cpos < chars.len() {
            match chars[cpos] {
                b'f' => opt_f_missing = false,
                b'u' => {
                    uflag = true;
                    opt_f_missing = false;
                }
                b'B' | b'M' | b'S' => {
                    if cpos + 1 < chars.len() {
                        emit_stderr(sys, &format_ul_warnx(program_name, b"bad usage"));
                        emit_stderr(sys, &format_ul_try_help(program_name));
                        return 1;
                    }
                    let kind = match chars[cpos] {
                        b'B' => BIN_DIR,
                        b'M' => MAN_DIR,
                        _ => SRC_DIR,
                    };
                    i += 1;
                    ls.retain(|e| (e.kind & kind) == 0);
                    let mut j = i;
                    while j < args.len() {
                        if args[j].starts_with(b"-") {
                            break;
                        }
                        add_dir(&mut ls, kind, args[j], sys);
                        i = j;
                        j += 1;
                    }
                    opt_f_missing = true;
                }
                b'b' | b'm' | b's' => {
                    if want_resetable {
                        want = ALL_DIRS;
                        want_resetable = false;
                    }
                    let bit = match chars[cpos] {
                        b'b' => BIN_DIR,
                        b'm' => MAN_DIR,
                        _ => SRC_DIR,
                    };
                    want = if want == ALL_DIRS { bit } else { want | bit };
                    opt_f_missing = false;
                }
                b'l' => {
                    for ent in &ls {
                        let tag = match ent.kind {
                            BIN_DIR => "bin",
                            MAN_DIR => "man",
                            SRC_DIR => "src",
                            _ => "???",
                        };
                        out.extend_from_slice(
                            format!("{tag}: {}\n", String::from_utf8_lossy(&ent.path)).as_bytes(),
                        );
                    }
                }
                b'g' => use_glob = true,
                b'V' => {
                    let text = format_ul_version(program_name);
                    return if write_stdout_checked(sys, program_name, &text, 1).is_ok() {
                        0
                    } else {
                        1
                    };
                }
                b'h' => {
                    let text = help_text(program_name);
                    return if write_stdout_checked(sys, program_name, &text, 1).is_ok() {
                        0
                    } else {
                        1
                    };
                }
                _ => {
                    emit_stderr(sys, &format_ul_warnx(program_name, b"bad usage"));
                    emit_stderr(sys, &format_ul_try_help(program_name));
                    return 1;
                }
            }
            if arg_i < i {
                break;
            }
            cpos += 1;
        }
        i += 1;
    }

    if opt_f_missing {
        emit_stderr(sys, &format_ul_warnx(program_name, b"option -f is missing"));
        return 1;
    }
    if !out.is_empty() && write_stdout_checked(sys, program_name, &out, 1).is_err() {
        return 1;
    }
    0
}
