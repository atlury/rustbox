// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;

pub fn is_echo_flag_bytes(arg: &[u8]) -> bool {
    if arg.len() < 2 || arg[0] != b'-' {
        return false;
    }
    let mut i = 1;
    while i < arg.len() {
        if !matches!(arg[i], b'e' | b'E' | b'n') {
            return false;
        }
        i += 1;
    }
    true
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn is_octal_digit(b: u8) -> bool {
    (b'0'..=b'7').contains(&b)
}

/// Render GNU `echo` output bytes (matching `DEFAULT_ECHO_TO_XPG = false`).
pub fn render_echo(args: &[&[u8]], posixly_correct: bool) -> Vec<u8> {
    let mut display_return = true;
    let mut do_v9 = false;
    let allow_options = !posixly_correct || (!args.is_empty() && args[0] == b"-n");

    let mut idx = 0;
    if allow_options {
        while idx < args.len() && is_echo_flag_bytes(args[idx]) {
            let flags = &args[idx][1..];
            let mut j = 0;
            while j < flags.len() {
                match flags[j] {
                    b'e' => do_v9 = true,
                    b'E' => do_v9 = false,
                    b'n' => display_return = false,
                    _ => {}
                }
                j += 1;
            }
            idx += 1;
        }
    }

    let mut out = Vec::new();
    let interpret = do_v9 || posixly_correct;

    while idx < args.len() {
        let s = args[idx];
        if !interpret {
            out.extend_from_slice(s);
        } else {
            let mut i = 0;
            while i < s.len() {
                let b = s[i];
                if b == b'\\' && i + 1 < s.len() {
                    i += 1;
                    let esc = s[i];
                    match esc {
                        b'a' => out.push(0x07),
                        b'b' => out.push(0x08),
                        b'c' => return out,
                        b'e' => out.push(0x1b),
                        b'f' => out.push(0x0c),
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'v' => out.push(0x0b),
                        b'\\' => out.push(b'\\'),
                        b'x' => {
                            if i + 1 < s.len() {
                                if let Some(d1) = hex_val(s[i + 1]) {
                                    i += 1;
                                    let mut val = d1;
                                    if i + 1 < s.len() {
                                        if let Some(d2) = hex_val(s[i + 1]) {
                                            i += 1;
                                            val = val * 16 + d2;
                                        }
                                    }
                                    out.push(val);
                                } else {
                                    out.extend_from_slice(b"\\x");
                                }
                            } else {
                                out.extend_from_slice(b"\\x");
                            }
                        }
                        b'0' => {
                            let mut val = 0u8;
                            let mut count = 0;
                            while count < 3 && i + 1 < s.len() && is_octal_digit(s[i + 1]) {
                                i += 1;
                                val = val.wrapping_mul(8).wrapping_add(s[i] - b'0');
                                count += 1;
                            }
                            out.push(val);
                        }
                        b'1'..=b'7' => {
                            let mut val = esc - b'0';
                            let mut count = 1;
                            while count < 3 && i + 1 < s.len() && is_octal_digit(s[i + 1]) {
                                i += 1;
                                val = val.wrapping_mul(8).wrapping_add(s[i] - b'0');
                                count += 1;
                            }
                            out.push(val);
                        }
                        other => {
                            out.push(b'\\');
                            out.push(other);
                        }
                    }
                } else {
                    out.push(b);
                }
                i += 1;
            }
        }
        idx += 1;
        if idx < args.len() {
            out.push(b' ');
        }
    }

    if display_return {
        out.push(b'\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn echo_matches_gnu_cases() {
        assert_eq!(render_echo(&[], false), b"\n");
        assert_eq!(render_echo(&[b"-n", b"no newline"], false), b"no newline");
        assert_eq!(render_echo(&[b"-e", br"a\tb\n"], false), b"a\tb\n\n");
        assert_eq!(render_echo(&[b"-E", br"a\tb"], false), br"a\tb" .iter().copied().chain([b'\n']).collect::<Vec<u8>>());
        assert_eq!(render_echo(&[b"-ne", br"\x41\101"], false), b"AA");
        assert_eq!(render_echo(&[b"-e", br"a\cb", b"rest"], false), b"a");
        assert_eq!(render_echo(&[b"--", b"value"], false), b"-- value\n");
        assert_eq!(render_echo(&[b"-x"], false), b"-x\n");
        assert_eq!(render_echo(&[b"-"], false), b"-\n");
    }
}
