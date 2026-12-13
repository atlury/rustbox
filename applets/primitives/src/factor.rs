// SPDX-License-Identifier: GPL-3.0-or-later
use super::{options, stream, write_fd};
use alloc::{string::String, vec::Vec};
use rustbox_core::factor::{BigUint, factorize};

fn show(token: &[u8], exponents: bool) -> Result<bool, String> {
    let s = token.trim_ascii_start();
    let Some(n) = BigUint::from_decimal(s.strip_prefix(b"+").unwrap_or(s)) else {
        let quoted = rustbox_core::quote::quote_shell_escape_always(
            token,
            rustbox_core::locale::LocaleKind::Posix,
        );
        write_fd(2, b"factor: ")?;
        write_fd(2, &quoted)?;
        write_fd(2, b" is not a valid positive integer\n")?;
        return Ok(false);
    };
    let mut line = Vec::new();
    n.append_decimal(&mut line);
    line.push(b':');
    let factors = factorize(&n);
    for group in factors.chunk_by(|a, b| a == b) {
        for p in if exponents { &group[..1] } else { group } {
            line.push(b' ');
            p.append_decimal(&mut line);
        }
        if exponents && group.len() > 1 {
            line.push(b'^');
            BigUint::from_u128(group.len() as u128).append_decimal(&mut line);
        }
    }
    line.push(b'\n');
    write_fd(1, &line)?;
    Ok(true)
}
pub fn run(args: &[&[u8]]) -> Result<(), String> {
    let opts = options(args, &[(b'h', b"exponents")], false, &[])?;
    if opts.info(b"factor [-h|--exponents] [NUMBER...]\nPrint the prime factors of each nonnegative integer.\n")? {return Ok(());}
    let exp = opts.flags.contains(&b'h');
    let mut ok = true;
    if opts.operands.is_empty() {
        let files = stream::confine(&[b"-"])?;
        let r = files[0].open()?;
        let mut buf = [0; 8192];
        let mut word = Vec::new();
        loop {
            let n = r.read(&mut buf)?;
            for &b in &buf[..n] {
                if matches!(b, b' ' | b'\t' | b'\n') {
                    if !word.is_empty() {
                        ok &= show(&word, exp)?;
                        word.clear();
                    }
                } else {
                    word.push(b);
                }
            }
            if n == 0 {
                break;
            }
        }
        if !word.is_empty() {
            ok &= show(&word, exp)?;
        }
    } else {
        stream::confine(&[])?;
        for n in opts.operands {
            ok &= show(n, exp)?;
        }
    }
    if !ok {
        stream::exit(1);
    }
    Ok(())
}
