// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;

use crate::diag::append_try_help;
use crate::locale::LocaleKind;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OptArgKind {
    None,
    Required,
    Optional,
}

#[derive(Clone, Copy, Debug)]
pub struct OptSpec<'a> {
    pub long: &'a str,
    pub short: Option<u8>,
    pub arg_kind: OptArgKind,
    pub val: i32,
}

impl<'a> OptSpec<'a> {
    pub const fn new(long: &'a str, short: Option<u8>, arg_kind: OptArgKind, val: i32) -> Self {
        Self { long, short, arg_kind, val }
    }

    pub const fn flag(long: &'a str, short: u8) -> Self {
        Self { long, short: Some(short), arg_kind: OptArgKind::None, val: short as i32 }
    }

    pub const fn req(long: &'a str, short: u8) -> Self {
        Self { long, short: Some(short), arg_kind: OptArgKind::Required, val: short as i32 }
    }

    pub const fn opt(long: &'a str, short: u8) -> Self {
        Self { long, short: Some(short), arg_kind: OptArgKind::Optional, val: short as i32 }
    }

    pub const fn short_flag(short: u8) -> Self {
        Self { long: "", short: Some(short), arg_kind: OptArgKind::None, val: short as i32 }
    }

    pub const fn short_req(short: u8) -> Self {
        Self { long: "", short: Some(short), arg_kind: OptArgKind::Required, val: short as i32 }
    }

    pub const fn short_opt(short: u8) -> Self {
        Self { long: "", short: Some(short), arg_kind: OptArgKind::Optional, val: short as i32 }
    }

    pub const fn long_flag(long: &'a str, val: i32) -> Self {
        Self { long, short: None, arg_kind: OptArgKind::None, val }
    }

    pub const fn long_req(long: &'a str, val: i32) -> Self {
        Self { long, short: None, arg_kind: OptArgKind::Required, val }
    }

    pub const fn long_opt(long: &'a str, val: i32) -> Self {
        Self { long, short: None, arg_kind: OptArgKind::Optional, val }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GetoptMode {
    /// Equivalent to leading `'+'` in optstring (or POSIXLY_CORRECT): stop at first non-option.
    StopAtFirstNonOpt,
    /// Permute non-options to the end unless `POSIXLY_CORRECT` is set.
    Permute,
    /// Equivalent to leading `'-'` in optstring: emit non-options in order as `val = 1` unless `POSIXLY_CORRECT`.
    ReturnInOrder,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OptEvent<'a> {
    Option { val: i32, arg: Option<&'a [u8]> },
    Help,
    Version,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedArgs<'a> {
    pub events: Vec<OptEvent<'a>>,
    pub operands: Vec<&'a [u8]>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OptError {
    pub stderr: Vec<u8>,
}

const HELP_VAL: i32 = -130;
const VERSION_VAL: i32 = -131;

fn append_char_for_error(out: &mut Vec<u8>, b: u8, locale: LocaleKind) {
    let printable = match locale {
        LocaleKind::Iso88591 => (0x20..=0x7e).contains(&b) || (0xa0..=0xff).contains(&b),
        _ => (0x20..=0x7e).contains(&b),
    };
    if printable {
        out.push(b);
    } else {
        out.push(b'\\');
        out.push(b'0' + (b >> 6));
        out.push(b'0' + ((b >> 3) & 7));
        out.push(b'0' + (b & 7));
    }
}

fn make_error(program_name: &[u8], body: &[u8]) -> OptError {
    let mut stderr = Vec::with_capacity(program_name.len() + body.len() + 64);
    stderr.extend_from_slice(program_name);
    stderr.extend_from_slice(b": ");
    stderr.extend_from_slice(body);
    stderr.push(b'\n');
    append_try_help(&mut stderr, program_name);
    OptError { stderr }
}

/// Parse GNU `getopt_long` options + standard `--help`/`--version`.
/// Mirrors GNU glibc/gnulib `getopt_long` behavior:
/// - Single `-` is an operand.
/// - `--` stops option parsing; remaining args are operands.
/// - Unambiguous prefix matching on `--long` names (including `--help` and `--version`).
/// - Short options allow bundled flags (`-az`) and inline (`-sfoo`) or separate (`-s foo`) args.
pub fn parse_getopt_long<'a>(
    program_name: &[u8],
    args: &[&'a [u8]],
    specs: &[OptSpec<'_>],
    mode: GetoptMode,
    posixly_correct: bool,
    locale: LocaleKind,
) -> Result<ParsedArgs<'a>, OptError> {
    let mut events = Vec::new();
    let mut operands: Vec<&'a [u8]> = Vec::new();
    let stop_at_first = mode == GetoptMode::StopAtFirstNonOpt || posixly_correct;

    let mut all_specs: Vec<(&[u8], OptArgKind, i32)> = Vec::with_capacity(specs.len() + 2);
    let mut i = 0;
    while i < specs.len() {
        if !specs[i].long.is_empty() {
            all_specs.push((specs[i].long.as_bytes(), specs[i].arg_kind, specs[i].val));
        }
        i += 1;
    }
    all_specs.push((b"help", OptArgKind::None, HELP_VAL));
    all_specs.push((b"version", OptArgKind::None, VERSION_VAL));

    let mut idx = 0;
    while idx < args.len() {
        let arg = args[idx];
        if arg == b"--" {
            idx += 1;
            while idx < args.len() {
                operands.push(args[idx]);
                idx += 1;
            }
            break;
        }
        if !arg.starts_with(b"-") || arg == b"-" {
            if stop_at_first {
                while idx < args.len() {
                    operands.push(args[idx]);
                    idx += 1;
                }
                break;
            } else if mode == GetoptMode::ReturnInOrder {
                events.push(OptEvent::Option {
                    val: 1,
                    arg: Some(arg),
                });
                idx += 1;
                continue;
            } else {
                operands.push(arg);
                idx += 1;
                continue;
            }
        }

        if arg.starts_with(b"--") {
            let rest = &arg[2..];
            let eq_pos = rest.iter().position(|&b| b == b'=');
            let (name, inline_val) = match eq_pos {
                Some(pos) => (&rest[..pos], Some(&rest[pos + 1..])),
                None => (rest, None),
            };

            // Exact match first, then prefix matches.
            let mut exact_idx: Option<usize> = None;
            let mut prefix_matches: Vec<usize> = Vec::new();
            let mut s = 0;
            while s < all_specs.len() {
                let cand = all_specs[s].0;
                if cand == name {
                    exact_idx = Some(s);
                    break;
                }
                if cand.starts_with(name) {
                    prefix_matches.push(s);
                }
                s += 1;
            }

            let matched = if let Some(ei) = exact_idx {
                ei
            } else if prefix_matches.len() == 1 {
                prefix_matches[0]
            } else if prefix_matches.len() > 1 {
                let mut body = Vec::from(&b"option '--"[..]);
                body.extend_from_slice(name);
                body.extend_from_slice(b"' is ambiguous; possibilities:");
                let mut p = 0;
                while p < prefix_matches.len() {
                    body.extend_from_slice(b" '--");
                    body.extend_from_slice(all_specs[prefix_matches[p]].0);
                    body.push(b'\'');
                    p += 1;
                }
                return Err(make_error(program_name, &body));
            } else {
                let mut body = Vec::from(&b"unrecognized option '"[..]);
                body.extend_from_slice(arg);
                body.push(b'\'');
                return Err(make_error(program_name, &body));
            };

            let (matched_name, arg_kind, val) = all_specs[matched];
            match arg_kind {
                OptArgKind::None => {
                    if inline_val.is_some() {
                        let mut body = Vec::from(&b"option '--"[..]);
                        body.extend_from_slice(matched_name);
                        body.extend_from_slice(b"' doesn't allow an argument");
                        return Err(make_error(program_name, &body));
                    }
                    if val == HELP_VAL {
                        events.push(OptEvent::Help);
                        return Ok(ParsedArgs { events, operands });
                    } else if val == VERSION_VAL {
                        events.push(OptEvent::Version);
                        return Ok(ParsedArgs { events, operands });
                    } else {
                        events.push(OptEvent::Option { val, arg: None });
                    }
                }
                OptArgKind::Required => {
                    let optarg = if let Some(v) = inline_val {
                        v
                    } else if idx + 1 < args.len() {
                        idx += 1;
                        args[idx]
                    } else {
                        let mut body = Vec::from(&b"option '--"[..]);
                        body.extend_from_slice(matched_name);
                        body.extend_from_slice(b"' requires an argument");
                        return Err(make_error(program_name, &body));
                    };
                    events.push(OptEvent::Option {
                        val,
                        arg: Some(optarg),
                    });
                }
                OptArgKind::Optional => {
                    events.push(OptEvent::Option {
                        val,
                        arg: inline_val,
                    });
                }
            }
            idx += 1;
            continue;
        }

        // Short option(s): arg starts with '-' and len >= 2
        let mut pos = 1;
        while pos < arg.len() {
            let ch = arg[pos];
            let mut found: Option<&OptSpec<'_>> = None;
            let mut s = 0;
            while s < specs.len() {
                if specs[s].short == Some(ch) {
                    found = Some(&specs[s]);
                    break;
                }
                s += 1;
            }
            let Some(spec) = found else {
                let mut body = Vec::from(&b"invalid option -- '"[..]);
                append_char_for_error(&mut body, ch, locale);
                body.push(b'\'');
                return Err(make_error(program_name, &body));
            };
            match spec.arg_kind {
                OptArgKind::None => {
                    events.push(OptEvent::Option {
                        val: spec.val,
                        arg: None,
                    });
                    pos += 1;
                }
                OptArgKind::Required => {
                    let optarg = if pos + 1 < arg.len() {
                        &arg[pos + 1..]
                    } else if idx + 1 < args.len() {
                        idx += 1;
                        args[idx]
                    } else {
                        let mut body = Vec::from(&b"option requires an argument -- '"[..]);
                        append_char_for_error(&mut body, ch, locale);
                        body.push(b'\'');
                        return Err(make_error(program_name, &body));
                    };
                    events.push(OptEvent::Option {
                        val: spec.val,
                        arg: Some(optarg),
                    });
                    break;
                }
                OptArgKind::Optional => {
                    let optarg = if pos + 1 < arg.len() {
                        Some(&arg[pos + 1..])
                    } else {
                        None
                    };
                    events.push(OptEvent::Option {
                        val: spec.val,
                        arg: optarg,
                    });
                    if optarg.is_some() {
                        break;
                    }
                    pos += 1;
                }
            }
        }
        idx += 1;
    }

    Ok(ParsedArgs { events, operands })
}

/// Equivalent to GNU `parse_gnu_standard_options_only` with `scan_all = false` (`+` mode).
pub fn parse_standard_options_only<'a>(
    program_name: &[u8],
    args: &[&'a [u8]],
    locale: LocaleKind,
) -> Result<ParsedArgs<'a>, OptError> {
    parse_getopt_long(
        program_name,
        args,
        &[],
        GetoptMode::StopAtFirstNonOpt,
        true,
        locale,
    )
}

/// Equivalent to GNU `parse_gnu_standard_options_only` with `scan_all = true` (`""` mode).
pub fn parse_standard_options_scan_all<'a>(
    program_name: &[u8],
    args: &[&'a [u8]],
    posixly_correct: bool,
    locale: LocaleKind,
) -> Result<ParsedArgs<'a>, OptError> {
    parse_getopt_long(
        program_name,
        args,
        &[],
        GetoptMode::Permute,
        posixly_correct,
        locale,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_short_bundled_and_long_options() {
        let specs = [
            OptSpec::flag("multiple", b'a'),
            OptSpec::req("suffix", b's'),
            OptSpec::flag("zero", b'z'),
        ];
        let args = [&b"-zs.c"[..], b"a.c", b"-x"];
        let parsed = parse_getopt_long(
            b"basename",
            &args,
            &specs,
            GetoptMode::StopAtFirstNonOpt,
            false,
            LocaleKind::Posix,
        )
        .unwrap();
        assert_eq!(
            parsed.events,
            alloc::vec![
                OptEvent::Option {
                    val: b'z' as i32,
                    arg: None
                },
                OptEvent::Option {
                    val: b's' as i32,
                    arg: Some(b".c")
                },
            ]
        );
        assert_eq!(parsed.operands, alloc::vec![&b"a.c"[..], b"-x"]);
    }

    #[test]
    fn reports_gnu_invalid_option() {
        let err = parse_standard_options_only(b"tty", &[b"-x"], LocaleKind::Utf8).unwrap_err();
        assert_eq!(
            err.stderr,
            b"tty: invalid option -- 'x'\nTry 'tty --help' for more information.\n"
        );
    }
}
