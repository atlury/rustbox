// SPDX-License-Identifier: GPL-3.0-or-later

extern crate alloc;

use alloc::vec::Vec;

use crate::diag::{append_try_help, format_error};
use crate::locale::LocaleKind;
use crate::quote::quote_locale;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArgMatchError {
    Invalid,
    Ambiguous,
}

/// Match `arg` against `candidates` using GNU `argmatch` exact-then-prefix rules,
/// treating multiple matching candidates with equal `T` values as unambiguous.
pub fn argmatch<T: Copy + PartialEq>(
    arg: &[u8],
    candidates: &[(&[u8], T)],
) -> Result<T, ArgMatchError> {
    for &(name, val) in candidates {
        if name == arg {
            return Ok(val);
        }
    }
    let mut matched: Option<T> = None;
    for &(name, val) in candidates {
        if name.starts_with(arg) {
            match matched {
                None => matched = Some(val),
                Some(prev) if prev == val => {}
                Some(_) => return Err(ArgMatchError::Ambiguous),
            }
        }
    }
    matched.ok_or(ArgMatchError::Invalid)
}

/// Format the GNU `XARGMATCH` invalid/ambiguous diagnostic plus valid-arguments list
/// and `Try '...' --help` footer.
pub fn format_argmatch_error<T: PartialEq>(
    program_name: &[u8],
    context: &[u8],
    arg: &[u8],
    candidates: &[(&[u8], T)],
    err: ArgMatchError,
    locale: LocaleKind,
) -> Vec<u8> {
    let prefix: &[u8] = match err {
        ArgMatchError::Invalid => b"invalid argument ",
        ArgMatchError::Ambiguous => b"ambiguous argument ",
    };
    let mut msg = Vec::from(prefix);
    msg.extend_from_slice(&quote_locale(arg, locale));
    msg.extend_from_slice(b" for ");
    msg.extend_from_slice(&quote_locale(context, locale));
    let mut out = format_error(program_name, None, &msg);
    out.extend_from_slice(b"Valid arguments are:\n");
    let mut emitted = alloc::vec![false; candidates.len()];
    for (idx, &(name, ref val)) in candidates.iter().enumerate() {
        if emitted[idx] {
            continue;
        }
        out.extend_from_slice(b"  - ");
        out.extend_from_slice(&quote_locale(name, locale));
        for j in (idx + 1)..candidates.len() {
            if !emitted[j] && candidates[j].1 == *val {
                emitted[j] = true;
                out.extend_from_slice(b", ");
                out.extend_from_slice(&quote_locale(candidates[j].0, locale));
            }
        }
        out.push(b'\n');
    }
    append_try_help(&mut out, program_name);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_exact_and_unambiguous_prefixes() {
        let items = [
            (&b"warn"[..], 1),
            (b"warn-nopipe", 2),
            (b"exit", 3),
            (b"exit-nopipe", 4),
        ];
        assert_eq!(argmatch(b"warn", &items), Ok(1));
        assert_eq!(argmatch(b"w", &items), Err(ArgMatchError::Ambiguous));
        assert_eq!(argmatch(b"bad", &items), Err(ArgMatchError::Invalid));
    }

    #[test]
    fn deduplicates_synonymous_candidates() {
        let items = [(&b"atime"[..], 1), (b"access", 1), (b"mtime", 2)];
        assert_eq!(argmatch(b"a", &items), Ok(1));
        assert_eq!(argmatch(b"m", &items), Ok(2));
    }
}
