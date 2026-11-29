// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::diag::{
    Author, HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info,
    append_try_help, format_error, format_quoteaf, format_version_authors,
};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::quote::quote_locale;
use rustbox_core::size::{TruncateParseError, TruncateRelMode, parse_truncate_size};
use rustbox_sys::{FileStat, Sys};

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const ENOENT: i32 = 2;

const AUTHORS: &[Author] = &[Author {
    ascii: "Padraig Brady",
    utf8: "Pádraig Brady",
}];

const SPECS: [OptSpec<'static>; 4] = [
    OptSpec {
        long: "no-create",
        short: Some(b'c'),
        arg_kind: OptArgKind::None,
        val: b'c' as i32,
    },
    OptSpec {
        long: "io-blocks",
        short: Some(b'o'),
        arg_kind: OptArgKind::None,
        val: b'o' as i32,
    },
    OptSpec {
        long: "reference",
        short: Some(b'r'),
        arg_kind: OptArgKind::Required,
        val: b'r' as i32,
    },
    OptSpec {
        long: "size",
        short: Some(b's'),
        arg_kind: OptArgKind::Required,
        val: b's' as i32,
    },
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " OPTION... FILE...\n",
            "Shrink or extend the size of each FILE to the specified size\n\n",
            "A FILE argument that does not exist is created.\n\n",
            "If a FILE is larger than the specified size, the extra data is lost.\n",
            "If a FILE is shorter, it is extended and the sparse extended part (hole)\n",
            "reads as zero bytes.\n\n",
            "Mandatory arguments to long options are mandatory for short options too.\n",
            "  -c, --no-create        do not create any files\n",
            "  -o, --io-blocks        treat SIZE as number of IO blocks instead of bytes\n",
            "  -r, --reference=RFILE  base size on RFILE\n",
            "  -s, --size=SIZE        set or adjust the file size by SIZE bytes\n",
        )
        .as_bytes(),
    );
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    out.extend_from_slice(
        concat!(
            "\n",
            "The SIZE argument is an integer and optional unit (example: 10K is 10*1024).\n",
            "Units are K,M,G,T,P,E,Z,Y,R,Q (powers of 1024) or KB,MB,... (powers of 1000).\n",
            "Binary prefixes can be used, too: KiB=K, MiB=M, and so on.\n\n",
            "SIZE may also be prefixed by one of the following modifying characters:\n",
            "'+' extend by, '-' reduce by, '<' at most, '>' at least,\n",
            "'/' round down to multiple of, '%' round up to multiple of.\n",
        )
        .as_bytes(),
    );
    append_ancillary_info(&mut out, "truncate");
    out
}

fn usable_st_size(st: &FileStat) -> bool {
    let ftype = st.mode & 0o170000;
    ftype == 0o100000 || ftype == 0o120000
}

fn do_ftruncate(
    fd: i32,
    fname: &[u8],
    mut ssize: i64,
    rsize: i64,
    rel_mode: TruncateRelMode,
    block_mode: bool,
    program_name: &[u8],
    locale: rustbox_core::locale::LocaleKind,
    sys: &mut dyn Sys,
) -> bool {
    let mut sb = FileStat::default();
    if block_mode || (rel_mode != TruncateRelMode::Abs && rsize < 0) {
        match sys.fstat_fd(fd) {
            Ok(s) => sb = s,
            Err(errno) => {
                let mut msg = Vec::from(&b"cannot fstat "[..]);
                msg.extend_from_slice(&format_quoteaf(fname, locale));
                emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                return false;
            }
        }
    }

    if block_mode {
        let blksize = if sb.blksize > 0 { sb.blksize } else { 512 };
        let ssize0 = ssize;
        match ssize.checked_mul(blksize) {
            Some(prod) => ssize = prod,
            None => {
                let mut msg = Vec::from(
                    format!("overflow in {ssize0} * {blksize} byte blocks for file ").as_bytes(),
                );
                msg.extend_from_slice(&format_quoteaf(fname, locale));
                emit_stderr(sys, &format_error(program_name, None, &msg));
                return false;
            }
        }
    }

    let mut nsize = if rel_mode != TruncateRelMode::Abs {
        let fsize = if rsize >= 0 {
            rsize
        } else if usable_st_size(&sb) {
            if sb.size < 0 {
                let mut msg = format_quoteaf(fname, locale);
                msg.extend_from_slice(b" has unusable, apparently negative size");
                emit_stderr(sys, &format_error(program_name, None, &msg));
                return false;
            }
            sb.size
        } else {
            match sys.lseek_end(fd) {
                Ok(pos) => pos,
                Err(errno) => {
                    let mut msg = Vec::from(&b"cannot get the size of "[..]);
                    msg.extend_from_slice(&format_quoteaf(fname, locale));
                    emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                    return false;
                }
            }
        };

        match rel_mode {
            TruncateRelMode::Min => fsize.max(ssize),
            TruncateRelMode::Max => fsize.min(ssize),
            TruncateRelMode::RoundDown => fsize - (fsize % ssize),
            TruncateRelMode::RoundUp => {
                let rem = fsize % ssize;
                let add = if rem == 0 { 0 } else { ssize - rem };
                match fsize.checked_add(add) {
                    Some(v) => v,
                    None => {
                        let mut msg = Vec::from(&b"overflow extending size of file "[..]);
                        msg.extend_from_slice(&format_quoteaf(fname, locale));
                        emit_stderr(sys, &format_error(program_name, None, &msg));
                        return false;
                    }
                }
            }
            TruncateRelMode::Rel => match fsize.checked_add(ssize) {
                Some(v) => v,
                None => {
                    let mut msg = Vec::from(&b"overflow extending size of file "[..]);
                    msg.extend_from_slice(&format_quoteaf(fname, locale));
                    emit_stderr(sys, &format_error(program_name, None, &msg));
                    return false;
                }
            },
            TruncateRelMode::Abs => ssize,
        }
    } else {
        ssize
    };

    if nsize < 0 {
        nsize = 0;
    }

    if let Err(errno) = sys.ftruncate_fd(fd, nsize) {
        let mut msg = Vec::from(&b"failed to truncate "[..]);
        msg.extend_from_slice(&format_quoteaf(fname, locale));
        msg.extend_from_slice(format!(" at {nsize} bytes").as_bytes());
        emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
        return false;
    }

    true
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

    let mut no_create = false;
    let mut block_mode = false;
    let mut ref_file: Option<&[u8]> = None;
    let mut got_size = false;
    let mut size: i64 = 0;
    let mut rel_mode = TruncateRelMode::Abs;

    for ev in &parsed.events {
        match *ev {
            OptEvent::Option { val, .. } if val == b'c' as i32 => no_create = true,
            OptEvent::Option { val, .. } if val == b'o' as i32 => block_mode = true,
            OptEvent::Option { val, arg } if val == b'r' as i32 => ref_file = arg,
            OptEvent::Option { val, arg } if val == b's' as i32 => {
                let raw = arg.unwrap_or_default();
                match parse_truncate_size(raw) {
                    Ok((sz, rm)) => {
                        size = sz;
                        rel_mode = rm;
                        got_size = true;
                    }
                    Err(TruncateParseError::MultipleRelativeModifiers) => {
                        emit_stderr(
                            sys,
                            &format_error(
                                program_name,
                                None,
                                b"multiple relative modifiers specified",
                            ),
                        );
                        let mut t = Vec::new();
                        append_try_help(&mut t, program_name);
                        emit_stderr(sys, &t);
                        return 1;
                    }
                    Err(TruncateParseError::DivisionByZero) => {
                        emit_stderr(sys, &format_error(program_name, None, b"division by zero"));
                        return 1;
                    }
                    Err(TruncateParseError::InvalidNumber | TruncateParseError::Overflow) => {
                        let trimmed = raw
                            .iter()
                            .position(|b| !b.is_ascii_whitespace())
                            .map_or(&[][..], |p| &raw[p..]);
                        let num_slice = trimmed
                            .strip_prefix(b"<")
                            .or_else(|| trimmed.strip_prefix(b">"))
                            .or_else(|| trimmed.strip_prefix(b"/"))
                            .or_else(|| trimmed.strip_prefix(b"%"))
                            .unwrap_or(trimmed);
                        let num_trimmed = num_slice
                            .iter()
                            .position(|b| !b.is_ascii_whitespace())
                            .map_or(&[][..], |p| &num_slice[p..]);
                        let mut msg = Vec::from(&b"Invalid number: "[..]);
                        msg.extend_from_slice(&quote_locale(num_trimmed, locale));
                        emit_stderr(sys, &format_error(program_name, None, &msg));
                        return 1;
                    }
                }
            }
            OptEvent::Help => {
                let text = help_text(program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Version => {
                let text = format_version_authors("truncate", AUTHORS, locale);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            _ => {}
        }
    }

    if ref_file.is_none() && !got_size {
        let mut msg = Vec::from(&b"you must specify either "[..]);
        msg.extend_from_slice(&quote_locale(b"--size", locale));
        msg.extend_from_slice(b" or ");
        msg.extend_from_slice(&quote_locale(b"--reference", locale));
        emit_stderr(sys, &format_error(program_name, None, &msg));
        let mut t = Vec::new();
        append_try_help(&mut t, program_name);
        emit_stderr(sys, &t);
        return 1;
    }

    if ref_file.is_some() && got_size && rel_mode == TruncateRelMode::Abs {
        let mut msg = Vec::from(&b"you must specify a relative "[..]);
        msg.extend_from_slice(&quote_locale(b"--size", locale));
        msg.extend_from_slice(b" with ");
        msg.extend_from_slice(&quote_locale(b"--reference", locale));
        emit_stderr(sys, &format_error(program_name, None, &msg));
        let mut t = Vec::new();
        append_try_help(&mut t, program_name);
        emit_stderr(sys, &t);
        return 1;
    }

    if block_mode && !got_size {
        let mut msg = quote_locale(b"--io-blocks", locale);
        msg.extend_from_slice(b" was specified but ");
        msg.extend_from_slice(&quote_locale(b"--size", locale));
        msg.extend_from_slice(b" was not");
        emit_stderr(sys, &format_error(program_name, None, &msg));
        let mut t = Vec::new();
        append_try_help(&mut t, program_name);
        emit_stderr(sys, &t);
        return 1;
    }

    if parsed.operands.is_empty() {
        emit_stderr(
            sys,
            &format_error(program_name, None, b"missing file operand"),
        );
        let mut t = Vec::new();
        append_try_help(&mut t, program_name);
        emit_stderr(sys, &t);
        return 1;
    }

    let mut rsize: i64 = -1;
    if let Some(rf) = ref_file {
        let sb = match sys.stat(rf, true) {
            Ok(s) => s,
            Err(errno) => {
                let mut msg = Vec::from(&b"cannot stat "[..]);
                msg.extend_from_slice(&format_quoteaf(rf, locale));
                emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                return 1;
            }
        };
        let file_size = if usable_st_size(&sb) {
            Ok(sb.size)
        } else {
            match sys.open_truncate_target(rf, true) {
                Ok(rfd) => {
                    let pos = sys.lseek_end(rfd);
                    let _ = sys.close_fd(rfd);
                    pos
                }
                Err(e) => Err(e),
            }
        };
        match file_size {
            Ok(sz) if sz >= 0 => {
                if !got_size {
                    size = sz;
                } else {
                    rsize = sz;
                }
            }
            Ok(_) | Err(_) => {
                let err_code = file_size.err().unwrap_or(0);
                let mut msg = Vec::from(&b"cannot get the size of "[..]);
                msg.extend_from_slice(&format_quoteaf(rf, locale));
                emit_stderr(sys, &format_error(program_name, Some(err_code), &msg));
                return 1;
            }
        }
    }

    let mut errors = false;
    for &fname in &parsed.operands {
        match sys.open_truncate_target(fname, no_create) {
            Err(errno) => {
                if !(no_create && errno == ENOENT) {
                    let mut msg = Vec::from(&b"cannot open "[..]);
                    msg.extend_from_slice(&format_quoteaf(fname, locale));
                    msg.extend_from_slice(b" for writing");
                    emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                    errors = true;
                }
            }
            Ok(fd) => {
                if !do_ftruncate(
                    fd,
                    fname,
                    size,
                    rsize,
                    rel_mode,
                    block_mode,
                    program_name,
                    locale,
                    sys,
                ) {
                    errors = true;
                }
                if let Err(errno) = sys.close_fd(fd) {
                    let mut msg = Vec::from(&b"failed to close "[..]);
                    msg.extend_from_slice(&format_quoteaf(fname, locale));
                    emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                    errors = true;
                }
            }
        }
    }

    if errors { 1 } else { 0 }
}
