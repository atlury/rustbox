// SPDX-License-Identifier: MIT AND GPL-3.0-or-later
//! Ported from engines/uutils-0.13.0/sum with the backup checksum routines.
use super::{options, stream, write_fd};
use alloc::{format, string::String};
use rustbox_core::sum::{bsd_step, sysv_fold};

pub(super) fn run(args: &[&[u8]]) -> Result<(), String> {
    let opts = options(args, &[(b'r', b""), (b's', b"sysv")], false, b"")?;
    if opts.info(b"Usage: sum [-r | -s | --sysv] [FILE]...\n")? {
        return Ok(());
    }
    let sysv = opts.flags.last() == Some(&b's');
    let stdin = [b"-".as_slice()];
    let names = if opts.operands.is_empty() {
        &stdin[..]
    } else {
        &opts.operands
    };
    let print_names = names.len() > 1 || names[0] != b"-";
    let inputs = stream::confine(names)?;
    let mut failed = false;
    for (&name, input) in names.iter().zip(inputs) {
        let result = input.open().and_then(|reader| {
            checksum(&reader, sysv).map_err(|e| match e {
                SumError::Read(message) => message,
                SumError::Overflow => "input length overflow".into(),
            })
        });
        match result {
            Ok((sum, bytes)) => {
                let blocks = bytes.div_ceil(if sysv { 512 } else { 1024 });
                let width = if sysv { 1 } else { 5 };
                let mut line = format!("{sum:0width$} {blocks:width$}").into_bytes();
                if print_names {
                    line.push(b' ');
                    line.extend_from_slice(name);
                }
                line.push(b'\n');
                write_fd(1, &line)?;
            }
            Err(error) => {
                write_fd(2, b"sum: ")?;
                write_fd(2, name)?;
                write_fd(2, format!(": {error}\n").as_bytes())?;
                failed = true;
            }
        }
    }
    if failed {
        stream::exit(1);
    }
    Ok(())
}

pub(crate) enum SumError {
    Read(String),
    Overflow,
}

pub(crate) fn checksum(reader: &stream::Reader, sysv: bool) -> Result<(u16, u64), SumError> {
    let mut buf = [0; 8192];
    let mut bytes = 0u64;
    let mut bsd = 0;
    let mut sum = 0u32;
    loop {
        let n = reader.read(&mut buf).map_err(SumError::Read)?;
        if n == 0 {
            break;
        }
        bytes = bytes.checked_add(n as u64).ok_or(SumError::Overflow)?;
        if sysv {
            sum = buf[..n]
                .iter()
                .fold(sum, |acc, &b| acc.wrapping_add(u32::from(b)));
        } else {
            bsd = buf[..n].iter().copied().fold(bsd, bsd_step);
        }
    }
    Ok(if sysv {
        (sysv_fold(sum), bytes)
    } else {
        (bsd, bytes)
    })
}
