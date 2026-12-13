// SPDX-License-Identifier: GPL-3.0-or-later
use super::{options, records::Records, stream};
use alloc::{
    string::{String, ToString},
    vec::Vec,
};
use rustbox_core::randint::{RandintState, randperm_new};
use rustbox_sys::primitives::{Access, Entropy, Resize, Sys};

struct Random<'a> {
    source: Entropy,
    sys: &'a Sys,
    buf: [u8; 4096],
    at: usize,
    end: usize,
}
impl Random<'_> {
    fn fill(&mut self, mut dst: &mut [u8]) -> Result<(), i32> {
        if matches!(self.source, Entropy::Zero) {
            dst.fill(0);
            return Ok(());
        }
        while !dst.is_empty() {
            if self.at == self.end {
                self.end = match &self.source {
                    Entropy::Kernel => {
                        self.sys.random_bytes(&mut self.buf)?;
                        self.buf.len()
                    }
                    Entropy::Input(r) => r.read(&mut self.buf).map_err(|_| 5)?,
                    Entropy::Zero => unreachable!(),
                };
                self.at = 0;
                if self.end == 0 {
                    return Err(5);
                }
            }
            let n = (self.end - self.at).min(dst.len());
            dst[..n].copy_from_slice(&self.buf[self.at..self.at + n]);
            self.at += n;
            dst = &mut dst[n..];
        }
        Ok(())
    }
}
fn uint(s: &[u8]) -> Result<usize, String> {
    core::str::from_utf8(s)
        .ok()
        .and_then(|n| n.parse().ok())
        .ok_or_else(|| "shuf: invalid integer".into())
}
pub fn run(args: &[&[u8]]) -> Result<(), String> {
    let opts = options(
        args,
        &[
            (b'e', b"echo"),
            (b'i', b"input-range"),
            (b'n', b"head-count"),
            (b'o', b"output"),
            (1, b"random-source"),
            (b'r', b"repeat"),
            (b'z', b"zero-terminated"),
        ],
        false,
        b"ino\x01",
    )?;
    if opts
        .info(b"shuf [-erz] [-n COUNT] [-i LO-HI] [-o FILE] [--random-source=FILE] [ARG...]\n")?
    {
        return Ok(());
    }
    let one = |key: u8| -> Result<Option<&[u8]>, String> {
        let mut v = opts.values.iter().filter(|v| v.0 == key).map(|v| v.1);
        let first = v.next();
        if v.any(|s| Some(s) != first) {
            return Err("shuf: conflicting option values".into());
        }
        Ok(first)
    };
    let output = one(b'o')?;
    let entropy = one(1)?;
    let echo = opts.flags.contains(&b'e');
    let repeat = opts.flags.contains(&b'r');
    let sep = if opts.flags.contains(&b'z') { 0 } else { b'\n' };
    let count = opts
        .values
        .iter()
        .filter(|v| v.0 == b'n')
        .map(|v| uint(v.1))
        .try_fold(usize::MAX, |n, v| v.map(|k| n.min(k)))?;
    let range = one(b'i')?
        .map(|s| -> Result<_, String> {
            let i = s
                .iter()
                .position(|&b| b == b'-')
                .ok_or("shuf: invalid range")?;
            let lo = uint(&s[..i])?;
            let hi = uint(&s[i + 1..])?;
            let len = (hi as u128 + 1)
                .checked_sub(lo as u128)
                .and_then(|n| usize::try_from(n).ok())
                .ok_or("shuf: invalid range")?;
            Ok((lo, len))
        })
        .transpose()?;
    if range.is_some() && (echo || !opts.operands.is_empty()) || !echo && opts.operands.len() > 1 {
        return Err("shuf: conflicting inputs".into());
    }
    let sys = Sys::confine(Access::NamedInputs)?;
    let mut input = None;
    if !echo && range.is_none() && count > 0 {
        let name = opts.operands.first().copied().unwrap_or(b"-");
        let pinned = stream::Operand::explicit(name);
        let known = pinned.regular_size()?;
        input = Some((Records::new(pinned.open()?), known));
    }
    let mut rng = Random {
        source: Entropy::open(entropy)?,
        sys: &sys,
        buf: [0; 4096],
        at: 0,
        end: 0,
    };
    let mut outputs = Resize::shuffle(output)?;
    let mut state = RandintState::default();
    let exhausted = |_| "shuf: cannot read random source".to_string();
    let mut lines = Vec::new();
    if let Some((mut input, bytes)) = input {
        let reservoir =
            !repeat && count != usize::MAX && bytes.is_none_or(|sz| sz > 8 * 1024 * 1024);
        let mut line = Vec::new();
        let mut seen = 0usize;
        loop {
            let slot = if reservoir && seen >= count {
                state
                    .genmax(seen as u64, |b| rng.fill(b))
                    .map_err(exhausted)? as usize
            } else {
                seen
            };
            if !input.next(sep, &mut line)? {
                break;
            }
            if !reservoir || seen < count {
                lines.push(core::mem::take(&mut line));
            } else if slot < count {
                core::mem::swap(&mut lines[slot], &mut line);
            }
            seen = seen.checked_add(1).ok_or("shuf: too many records")?;
        }
    }
    let n = if echo {
        opts.operands.len()
    } else {
        range.map_or(lines.len(), |r| r.1)
    };
    if repeat && count > 0 && n == 0 {
        return Err("shuf: no lines to repeat".into());
    }
    let permutation = if repeat {
        Vec::new()
    } else {
        randperm_new(&mut state, count.min(n), n, |b| rng.fill(b)).map_err(exhausted)?
    };
    let fd = if output.is_some() {
        let fd = outputs
            .descriptor(0)
            .map_err(|e| alloc::format!("shuf: output: Linux errno {e}"))?;
        sys.ftruncate_fd(fd, 0)
            .map_err(|e| alloc::format!("shuf: truncate: Linux errno {e}"))?;
        fd
    } else {
        1
    };
    let mut emitted = 0;
    loop {
        let i = if repeat {
            if count != usize::MAX && emitted == count {
                break;
            }
            state.choose(n as u64, |b| rng.fill(b)).map_err(exhausted)? as usize
        } else if let Some(&i) = permutation.get(emitted) {
            i
        } else {
            break;
        };
        let number;
        let row = if echo {
            opts.operands[i]
        } else if let Some((lo, _)) = range {
            number = alloc::format!("{}", lo + i);
            number.as_bytes()
        } else {
            &lines[i]
        };
        rustbox_sys::write_fd(fd, row)?;
        rustbox_sys::write_fd(fd, &[sep])?;
        emitted = emitted.saturating_add(1);
    }
    outputs
        .finish()
        .map_err(|e| alloc::format!("shuf: close: Linux errno {e}"))
}
