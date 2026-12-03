// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info, append_try_help,
    format_error, format_version,
};
use rustbox_core::getopt::{OptEvent, parse_standard_options_scan_all};
use rustbox_core::quote::{quote_locale, quote_shell_escape, quote_shell_escape_always};
use rustbox_core::size::{SizeError, parse_unsigned_with_suffix};
use rustbox_sys::Sys;

use crate::common::{
    InputReader, current_locale, emit_stderr, is_posixly_correct, write_stdout_checked,
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum StatusLevel {
    Default,
    None,
    Noxfer,
}

#[derive(Default)]
struct ConvFlags {
    ucase: bool,
    lcase: bool,
    swab: bool,
    sync_pad: bool,
    notrunc: bool,
    nocreat: bool,
    excl: bool,
    noerror: bool,
    fdatasync: bool,
    fsync: bool,
}

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(b" [OPERAND]...\n  or:  ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " OPTION\n",
            "Copy a file, converting and formatting according to the operands.\n\n",
            "  bs=BYTES        read and write up to BYTES bytes at a time (default: 512);\n",
            "                  overrides ibs and obs\n",
            "  cbs=BYTES       convert BYTES bytes at a time\n",
            "  conv=CONVS      convert the file as per the comma separated symbol list\n",
            "  count=N         copy only N input blocks\n",
            "  ibs=BYTES       read up to BYTES bytes at a time (default: 512)\n",
            "  if=FILE         read from FILE instead of standard input\n",
            "  iflag=FLAGS     read as per the comma separated symbol list\n",
            "  obs=BYTES       write BYTES bytes at a time (default: 512)\n",
            "  of=FILE         write to FILE instead of standard output\n",
            "  oflag=FLAGS     write as per the comma separated symbol list\n",
            "  seek=N          (or oseek=N) skip N obs sized output blocks\n",
            "  skip=N          (or iseek=N) skip N ibs sized input blocks\n",
            "  status=LEVEL    The LEVEL of information to print to standard error;\n",
            "                  'none' suppresses everything but error messages,\n",
            "                  'noxfer' suppresses the final transfer statistics,\n",
            "                  'progress' shows periodic transfer statistics\n\n",
            "N and BYTES may be followed by the following multiplicative suffixes:\n",
            "c=1, w=2, b=512, kB=1000, K=1024, MB=1000*1000, M=1024*1024, xM=M,\n",
            "GB=1000*1000*1000, G=1024*1024*1024, and so on for T, P, E, Z, Y, R, Q.\n",
            "Binary prefixes can be used, too: KiB=K, MiB=M, and so on.\n",
            "If N ends in 'B', it counts bytes not blocks.\n\n",
            "Each CONV symbol may be:\n\n",
            "  ascii     from EBCDIC to ASCII\n",
            "  ebcdic    from ASCII to EBCDIC\n",
            "  ibm       from ASCII to alternate EBCDIC\n",
            "  block     pad newline-terminated records with spaces to cbs-size\n",
            "  unblock   replace trailing spaces in cbs-size records with newline\n",
            "  lcase     change upper case to lower case\n",
            "  ucase     change lower case to upper case\n",
            "  sparse    try to seek rather than write all-NUL output blocks\n",
            "  swab      swap every pair of input bytes\n",
            "  sync      pad every input block with NULs to ibs-size; when used\n",
            "            with block or unblock, pad with spaces rather than NULs\n",
            "  excl      fail if the output file already exists\n",
            "  nocreat   do not create the output file\n",
            "  notrunc   do not truncate the output file\n",
            "  noerror   continue after read errors\n",
            "  fdatasync  physically write output file data before finishing\n",
            "  fsync     likewise, but also write metadata\n\n",
            "Each FLAG symbol may be:\n\n",
            "  append    append mode (makes sense only for output; conv=notrunc suggested)\n",
            "  direct    use direct I/O for data\n",
            "  directory  fail unless a directory\n",
            "  dsync     use synchronized I/O for data\n",
            "  sync      likewise, but also for metadata\n",
            "  fullblock  accumulate full blocks of input (iflag only)\n",
            "  nonblock  use non-blocking I/O\n",
            "  noatime   do not update access time\n",
            "  nocache   Request to drop cache.  See also oflag=sync\n",
            "  noctty    do not assign controlling terminal from file\n",
            "  nofollow  do not follow symlinks\n\n",
            "Sending a USR1 signal to a running 'dd' process makes it\n",
            "print I/O statistics to standard error and then resume copying.\n\n",
            "Options are:\n\n",
        )
        .as_bytes(),
    );
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    append_ancillary_info(&mut out, "dd");
    out
}

fn parse_dd_num(raw: &[u8]) -> Result<u64, SizeError> {
    if let Some(x_pos) = raw.iter().position(|&b| b == b'x') {
        let lhs = parse_dd_num(&raw[..x_pos])?;
        let rhs = parse_dd_num(&raw[x_pos + 1..])?;
        return lhs.checked_mul(rhs).ok_or(SizeError::Overflow);
    }
    let v = parse_unsigned_with_suffix(raw, b"cwbkKMGTPEZYRQ", false)?;
    u64::try_from(v).map_err(|_| SizeError::Overflow)
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
    let parsed = match parse_standard_options_scan_all(
        program_name,
        args,
        is_posixly_correct(sys),
        locale,
    ) {
        Ok(p) => p,
        Err(err) => {
            emit_stderr(sys, &err.stderr);
            return 1;
        }
    };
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
                let mut text = format_version("dd", &["Paul Rubin", "David MacKenzie", "Stuart Kemp"]);
                if let Some(pos) = text.windows(b" (GNU coreutils)".len()).position(|w| w == b" (GNU coreutils)") {
                    text.drain(pos + 2..pos + 6);
                }
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            _ => {}
        }
    }

    let mut input_file: Option<&[u8]> = None;
    let mut output_file: Option<&[u8]> = None;
    let mut ibs = 512usize;
    let mut obs = 512usize;
    let mut bs_opt: Option<usize> = None;
    let mut count_opt: Option<(u64, bool)> = None;
    let mut skip_opt: (u64, bool) = (0, false);
    let mut seek_opt: (u64, bool) = (0, false);
    let mut status = StatusLevel::Default;
    let mut conv = ConvFlags::default();
    let mut oflag_append = false;

    for &op in &parsed.operands {
        if let Some(eq) = op.iter().position(|&b| b == b'=') {
            let name = &op[..eq];
            let val = &op[eq + 1..];
            match name {
                b"if" => input_file = Some(val),
                b"of" => output_file = Some(val),
                b"ibs" => match parse_dd_num(val) {
                    Ok(v) if v > 0 => ibs = v as usize,
                    _ => {
                        let mut msg = Vec::from(&b"invalid number: "[..]);
                        msg.extend_from_slice(&quote_shell_escape_always(val, locale));
                        emit_stderr(sys, &format_error(program_name, None, &msg));
                        return 1;
                    }
                },
                b"obs" => match parse_dd_num(val) {
                    Ok(v) if v > 0 => obs = v as usize,
                    _ => {
                        let mut msg = Vec::from(&b"invalid number: "[..]);
                        msg.extend_from_slice(&quote_shell_escape_always(val, locale));
                        emit_stderr(sys, &format_error(program_name, None, &msg));
                        return 1;
                    }
                },
                b"bs" => match parse_dd_num(val) {
                    Ok(v) if v > 0 => bs_opt = Some(v as usize),
                    _ => {
                        let mut msg = Vec::from(&b"invalid number: "[..]);
                        msg.extend_from_slice(&quote_shell_escape_always(val, locale));
                        emit_stderr(sys, &format_error(program_name, None, &msg));
                        return 1;
                    }
                },
                b"cbs" => {
                    if parse_dd_num(val).is_err() {
                        let mut msg = Vec::from(&b"invalid number: "[..]);
                        msg.extend_from_slice(&quote_shell_escape_always(val, locale));
                        emit_stderr(sys, &format_error(program_name, None, &msg));
                        return 1;
                    }
                }
                b"count" => {
                    let (raw_num, is_bytes) = if let Some(s) = val.strip_suffix(b"B") {
                        (s, true)
                    } else {
                        (val, false)
                    };
                    match parse_dd_num(raw_num) {
                        Ok(v) => count_opt = Some((v, is_bytes)),
                        Err(_) => {
                            let mut msg = Vec::from(&b"invalid number: "[..]);
                            msg.extend_from_slice(&quote_shell_escape_always(val, locale));
                            emit_stderr(sys, &format_error(program_name, None, &msg));
                            return 1;
                        }
                    }
                }
                b"skip" | b"iseek" => {
                    let (raw_num, is_bytes) = if let Some(s) = val.strip_suffix(b"B") {
                        (s, true)
                    } else {
                        (val, false)
                    };
                    match parse_dd_num(raw_num) {
                        Ok(v) => skip_opt = (v, is_bytes),
                        Err(_) => {
                            let mut msg = Vec::from(&b"invalid number: "[..]);
                            msg.extend_from_slice(&quote_shell_escape_always(val, locale));
                            emit_stderr(sys, &format_error(program_name, None, &msg));
                            return 1;
                        }
                    }
                }
                b"seek" | b"oseek" => {
                    let (raw_num, is_bytes) = if let Some(s) = val.strip_suffix(b"B") {
                        (s, true)
                    } else {
                        (val, false)
                    };
                    match parse_dd_num(raw_num) {
                        Ok(v) => seek_opt = (v, is_bytes),
                        Err(_) => {
                            let mut msg = Vec::from(&b"invalid number: "[..]);
                            msg.extend_from_slice(&quote_shell_escape_always(val, locale));
                            emit_stderr(sys, &format_error(program_name, None, &msg));
                            return 1;
                        }
                    }
                }
                b"status" => match val {
                    b"none" => status = StatusLevel::None,
                    b"noxfer" => status = StatusLevel::Noxfer,
                    b"progress" => status = StatusLevel::Default,
                    _ => {
                        let mut msg = Vec::from(&b"invalid status level: "[..]);
                        msg.extend_from_slice(&quote_locale(val, locale));
                        emit_stderr(sys, &format_error(program_name, None, &msg));
                        return 1;
                    }
                },
                b"conv" => {
                    for sym in val.split(|&b| b == b',') {
                        match sym {
                            b"ucase" => conv.ucase = true,
                            b"lcase" => conv.lcase = true,
                            b"swab" => conv.swab = true,
                            b"sync" => conv.sync_pad = true,
                            b"notrunc" => conv.notrunc = true,
                            b"nocreat" => conv.nocreat = true,
                            b"excl" => conv.excl = true,
                            b"noerror" => conv.noerror = true,
                            b"fdatasync" => conv.fdatasync = true,
                            b"fsync" => conv.fsync = true,
                            _ => {
                                let mut msg = Vec::from(&b"invalid conversion: "[..]);
                                msg.extend_from_slice(&quote_locale(sym, locale));
                                let mut full = format_error(program_name, None, &msg);
                                append_try_help(&mut full, program_name);
                                emit_stderr(sys, &full);
                                return 1;
                            }
                        }
                    }
                }
                b"iflag" | b"oflag" => {
                    for sym in val.split(|&b| b == b',') {
                        if name == b"oflag" && sym == b"append" {
                            oflag_append = true;
                        }
                    }
                }
                _ => {
                    let mut msg = Vec::from(&b"unrecognized operand "[..]);
                    msg.extend_from_slice(&quote_shell_escape_always(op, locale));
                    let mut full = format_error(program_name, None, &msg);
                    append_try_help(&mut full, program_name);
                    emit_stderr(sys, &full);
                    return 1;
                }
            }
        } else {
            let mut msg = Vec::from(&b"unrecognized operand "[..]);
            msg.extend_from_slice(&quote_shell_escape_always(op, locale));
            let mut full = format_error(program_name, None, &msg);
            append_try_help(&mut full, program_name);
            emit_stderr(sys, &full);
            return 1;
        }
    }

    if let Some(bs) = bs_opt {
        ibs = bs;
        obs = bs;
    }

    let in_path = input_file.unwrap_or(b"-");
    let mut reader = match InputReader::open(in_path, sys) {
        Ok(r) => r,
        Err(errno) => {
            let mut msg = Vec::from(&b"failed to open "[..]);
            msg.extend_from_slice(&quote_shell_escape_always(in_path, locale));
            emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
            return 1;
        }
    };

    let skip_bytes = if skip_opt.1 {
        skip_opt.0
    } else {
        skip_opt.0.saturating_mul(ibs as u64)
    };

    let seek_bytes = if seek_opt.1 {
        seek_opt.0
    } else {
        seek_opt.0.saturating_mul(obs as u64)
    };

    let mut out_fd: Option<i32> = None;
    if let Some(path) = output_file {
        let trunc = !conv.notrunc && seek_bytes == 0;
        let fd = match sys.open_dd_output(path, !conv.nocreat, conv.excl, trunc, oflag_append) {
            Ok(fd) => fd,
            Err(errno) => {
                reader.close(sys);
                let mut msg = Vec::from(&b"failed to open "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(path, locale));
                emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                return 1;
            }
        };
        if seek_bytes > 0 {
            if let Err(errno) = sys.lseek_set(fd, seek_bytes as i64) {
                reader.close(sys);
                let _ = sys.close_fd(fd);
                let mut msg = Vec::from(&b"cannot seek "[..]);
                msg.extend_from_slice(&quote_shell_escape(path, locale));
                emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                return 1;
            }
            if !conv.notrunc {
                let _ = sys.ftruncate_fd(fd, seek_bytes as i64);
            }
        }
        out_fd = Some(fd);
    }

    if skip_bytes > 0 {
        let mut rem = skip_bytes;
        let mut skip_buf = Vec::new();
        skip_buf.resize(ibs.min(65536).max(1), 0);
        while rem > 0 {
            let ask = (rem as usize).min(skip_buf.len());
            match reader.read_chunk(&mut skip_buf[..ask], sys) {
                Ok(0) => break,
                Ok(n) => rem -= n as u64,
                Err(errno) => {
                    reader.close(sys);
                    if let Some(fd) = out_fd {
                        let _ = sys.close_fd(fd);
                    }
                    emit_stderr(sys, &format_error(program_name, Some(errno), b"reading input"));
                    return 1;
                }
            }
        }
    }

    let mut r_full = 0u64;
    let mut r_partial = 0u64;
    let mut w_full = 0u64;
    let mut w_partial = 0u64;
    let mut copied_bytes = 0u64;
    let mut leftover_swab: Option<u8> = None;
    let mut out_accum: Vec<u8> = Vec::new();
    let mut read_buf = Vec::new();
    read_buf.resize(ibs, 0);

    loop {
        let mut to_read = ibs;
        if let Some((cnt, is_bytes)) = count_opt {
            if is_bytes {
                if copied_bytes >= cnt {
                    break;
                }
                to_read = to_read.min((cnt - copied_bytes) as usize);
            } else if r_full + r_partial >= cnt {
                break;
            }
        }
        let n = match reader.read_chunk(&mut read_buf[..to_read], sys) {
            Ok(0) => break,
            Ok(n) => n,
            Err(errno) => {
                reader.close(sys);
                if let Some(fd) = out_fd {
                    let _ = sys.close_fd(fd);
                }
                emit_stderr(sys, &format_error(program_name, Some(errno), b"reading input"));
                return 1;
            }
        };
        let mut blk = read_buf[..n].to_vec();
        if blk.len() == ibs {
            r_full += 1;
        } else {
            r_partial += 1;
            if conv.sync_pad {
                blk.resize(ibs, 0);
            }
        }
        if conv.ucase {
            for b in &mut blk {
                *b = b.to_ascii_uppercase();
            }
        } else if conv.lcase {
            for b in &mut blk {
                *b = b.to_ascii_lowercase();
            }
        }
        if conv.swab {
            let mut swapped = Vec::with_capacity(blk.len() + 1);
            let mut i = 0usize;
            if let Some(prev) = leftover_swab.take() {
                if !blk.is_empty() {
                    swapped.push(blk[0]);
                    swapped.push(prev);
                    i = 1;
                } else {
                    swapped.push(prev);
                }
            }
            while i + 1 < blk.len() {
                swapped.push(blk[i + 1]);
                swapped.push(blk[i]);
                i += 2;
            }
            if i < blk.len() {
                leftover_swab = Some(blk[i]);
            }
            blk = swapped;
        }

        if bs_opt.is_some() && !conv.swab && !conv.ucase && !conv.lcase {
            if blk.len() == obs {
                w_full += 1;
            } else if !blk.is_empty() {
                w_partial += 1;
            }
            copied_bytes += blk.len() as u64;
            if let Some(fd) = out_fd {
                if let Err(errno) = sys.write_fd(fd, &blk) {
                    reader.close(sys);
                    emit_stderr(sys, &format_error(program_name, Some(errno), b"writing output"));
                    let _ = sys.close_fd(fd);
                    return 1;
                }
            } else if let Err(code) = write_stdout_checked(sys, program_name, &blk, 1) {
                reader.close(sys);
                return code;
            }
        } else {
            out_accum.extend_from_slice(&blk);
            while out_accum.len() >= obs {
                let chunk: Vec<u8> = out_accum.drain(..obs).collect();
                w_full += 1;
                copied_bytes += chunk.len() as u64;
                if let Some(fd) = out_fd {
                    if let Err(errno) = sys.write_fd(fd, &chunk) {
                        reader.close(sys);
                        emit_stderr(sys, &format_error(program_name, Some(errno), b"writing output"));
                        let _ = sys.close_fd(fd);
                        return 1;
                    }
                } else if let Err(code) = write_stdout_checked(sys, program_name, &chunk, 1) {
                    reader.close(sys);
                    return code;
                }
            }
        }
    }
    reader.close(sys);

    if let Some(rem) = leftover_swab {
        out_accum.push(rem);
    }
    while !out_accum.is_empty() {
        let n = out_accum.len().min(obs);
        let chunk: Vec<u8> = out_accum.drain(..n).collect();
        if n == obs {
            w_full += 1;
        } else {
            w_partial += 1;
        }
        copied_bytes += chunk.len() as u64;
        if let Some(fd) = out_fd {
            if let Err(errno) = sys.write_fd(fd, &chunk) {
                emit_stderr(sys, &format_error(program_name, Some(errno), b"writing output"));
                let _ = sys.close_fd(fd);
                return 1;
            }
        } else if let Err(code) = write_stdout_checked(sys, program_name, &chunk, 1) {
            return code;
        }
    }

    if let Some(fd) = out_fd {
        if conv.fdatasync {
            let _ = sys.fsync_fd(fd, true);
        } else if conv.fsync {
            let _ = sys.fsync_fd(fd, false);
        }
        let _ = sys.close_fd(fd);
    }

    if status != StatusLevel::None {
        let mut msg = format!("{r_full}+{r_partial} records in\n{w_full}+{w_partial} records out\n")
            .into_bytes();
        if status != StatusLevel::Noxfer {
            msg.extend_from_slice(format!("{copied_bytes} bytes copied\n").as_bytes());
        }
        emit_stderr(sys, &msg);
    }
    0
}
