// SPDX-License-Identifier: GPL-3.0-or-later
//! Translate a dircolors database into LS_COLORS assignments or a terminal preview.
use crate::{
    common::{current_locale, emit_stderr},
    records::Records,
};
use alloc::{format, vec::Vec};
use rustbox_core::{
    fnmatch_glob::fnmatch_noflags,
    getopt::{GetoptMode, OptEvent, OptSpec},
};
use rustbox_sys::{primitives::Sys, stream, write_fd};

const DEFAULT: &[u8] = include_bytes!("dircolors.db");
const PREVIEW: i32 = 256;
const OPTIONS: [OptSpec; 6] = [
    OptSpec::flag("bourne-shell", b'b'),
    OptSpec::long_flag("sh", b'b' as i32),
    OptSpec::flag("c-shell", b'c'),
    OptSpec::long_flag("csh", b'c' as i32),
    OptSpec::flag("print-database", b'p'),
    OptSpec::long_flag("print-ls-colors", PREVIEW),
];
const CODES: &[(&[u8], &[u8])] = &[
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
#[derive(PartialEq)]
enum Section {
    Global,
    Excluded,
    Matched,
    Active,
}
struct Database {
    term: Vec<u8>,
    colorterm: Vec<u8>,
    section: Section,
    preview: bool,
    output: Vec<u8>,
}
fn quoted(out: &mut Vec<u8>, bytes: &[u8], preview: bool) {
    if preview {
        out.extend_from_slice(bytes);
        return;
    }
    let mut escape = true;
    for &b in bytes {
        match b {
            b'\'' => {
                out.extend_from_slice(b"'\\'");
                escape = true;
            }
            b'\\' | b'^' => escape = !escape,
            _ => {
                if escape && matches!(b, b':' | b'=') {
                    out.push(b'\\');
                }
                escape = true;
            }
        }
        out.push(b);
    }
}
// GNU uses all six C-locale whitespace bytes, including vertical tab.
fn space(b: &u8) -> bool {
    matches!(*b, b' ' | b'\t'..=b'\r')
}
fn trim(bytes: &[u8]) -> &[u8] {
    let Some(first) = bytes.iter().position(|b| !space(b)) else {
        return &[];
    };
    let last = bytes.iter().rposition(|b| !space(b)).unwrap_or(first);
    &bytes[first..=last]
}
impl Database {
    fn line(&mut self, line: &[u8]) -> Result<(), &'static str> {
        let line = trim(line.split(|&b| b == 0).next().unwrap_or_default());
        if line.is_empty() || line.starts_with(b"#") {
            return Ok(());
        }
        let i = line.iter().position(space).unwrap_or(line.len());
        let key = &line[..i];
        let value = trim(line[i..].split(|&b| b == b'#').next().unwrap_or_default());
        if value.is_empty() {
            return Err("missing second token");
        }
        let selector = if key.eq_ignore_ascii_case(b"TERM") {
            Some(&self.term)
        } else if key.eq_ignore_ascii_case(b"COLORTERM") {
            Some(&self.colorterm)
        } else {
            None
        };
        if let Some(subject) = selector {
            if self.section != Section::Matched {
                self.section = if fnmatch_noflags(value, subject) {
                    Section::Matched
                } else {
                    Section::Excluded
                };
            }
            return Ok(());
        }
        if self.section == Section::Excluded {
            return Ok(());
        }
        if self.section == Section::Matched {
            self.section = Section::Active;
        }
        let item = if matches!(key.first(), Some(b'.' | b'*')) {
            key
        } else if let Some((_, code)) = CODES.iter().find(|(k, _)| key.eq_ignore_ascii_case(k)) {
            code
        } else if self.section == Section::Global
            || [b"COLOR".as_slice(), b"OPTIONS", b"EIGHTBIT"]
                .iter()
                .any(|k| key.eq_ignore_ascii_case(k))
        {
            return Ok(());
        } else {
            return Err("unrecognized keyword");
        };
        if self.preview {
            self.output.extend_from_slice(b"\x1b[");
            self.output.extend_from_slice(value);
            self.output.push(b'm');
        }
        if item.starts_with(b".") {
            self.output.push(b'*');
        }
        quoted(&mut self.output, item, self.preview);
        self.output.push(if self.preview { b'\t' } else { b'=' });
        quoted(&mut self.output, value, self.preview);
        self.output
            .extend_from_slice(if self.preview { b"\x1b[0m\n" } else { b":" });
        Ok(())
    }
}

pub fn run(prog: &[u8], args: &[&[u8]], sys: &mut Sys) -> i32 {
    let parsed = parse_cli_or_ret!(
        prog,
        args,
        &OPTIONS,
        GetoptMode::Permute,
        current_locale(sys),
        1,
        sys
    );
    let mut syntax = None;
    let mut print_db = false;
    let mut preview = false;
    for event in parsed.events {
        match event {
            OptEvent::Help => {
                let usage=b"Usage: dircolors [-b|-c] [FILE]\n       dircolors --print-ls-colors [FILE]\n       dircolors --print-database\n";
                return crate::common::emit_stdout_exit(sys, prog, usage, 1);
            }
            OptEvent::Version => {
                let version = rustbox_core::diag::format_version("dircolors", &["H. Peter Anvin"]);
                return crate::common::emit_stdout_exit(sys, prog, &version, 1);
            }
            OptEvent::Option { val: PREVIEW, .. } => preview = true,
            OptEvent::Option { val, .. } => match val as u8 {
                b'b' => syntax = Some(false),
                b'c' => syntax = Some(true),
                b'p' => print_db = true,
                _ => unreachable!(),
            },
        }
    }
    let result = (|| -> Result<(), alloc::string::String> {
        if (syntax.is_some() && (print_db || preview)) || (print_db && preview) {
            return Err("conflicting output formats".into());
        }
        if parsed.operands.len() > usize::from(!print_db) {
            return Err("extra operand".into());
        }
        let files = stream::confine(&parsed.operands)?;
        if print_db {
            return write_fd(1, DEFAULT);
        }
        let csh = match syntax {
            Some(v) => v,
            None if preview => false,
            None => {
                let shell = sys
                    .env_var(b"SHELL")
                    .filter(|s| !s.is_empty())
                    .ok_or("no SHELL environment variable, and no shell type option given")?;
                matches!(shell.rsplit(|&b| b == b'/').next(), Some(b"csh" | b"tcsh"))
            }
        };
        let mut db = Database {
            term: sys
                .env_var(b"TERM")
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| b"none".to_vec()),
            colorterm: sys.env_var(b"COLORTERM").unwrap_or_default(),
            section: Section::Global,
            preview,
            output: Vec::new(),
        };
        if let Some(file) = files.first() {
            let mut reader = Records::new(file.open()?);
            let mut line = Vec::new();
            let mut number = 0;
            let mut last_error = None;
            while reader.next(b'\n', &mut line)? {
                number += 1;
                if let Err(msg) = db.line(&line) {
                    let error = format!("line {number}: {msg}");
                    if let Some(previous) = last_error.replace(error) {
                        emit_stderr(sys, format!("dircolors: {previous}\n").as_bytes());
                    }
                }
            }
            if let Some(error) = last_error {
                return Err(error);
            }
        } else {
            for line in DEFAULT.split(|&b| b == b'\n') {
                db.line(line)?;
            }
        }
        if !preview {
            write_fd(
                1,
                if csh {
                    b"setenv LS_COLORS '"
                } else {
                    b"LS_COLORS='"
                },
            )?;
        }
        write_fd(1, &db.output)?;
        if !preview {
            write_fd(
                1,
                if csh {
                    b"'\n"
                } else {
                    b"';\nexport LS_COLORS\n"
                },
            )?;
        }
        Ok(())
    })();
    if let Err(error) = result {
        emit_stderr(sys, format!("dircolors: {error}\n").as_bytes());
        1
    } else {
        0
    }
}
