// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info, format_error,
    format_extra_operand, format_missing_operand, format_missing_operand_after, format_version,
};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::quote::quote_shell_escape;
use rustbox_sys::Sys;

use crate::common::{
    current_locale, emit_stderr, is_posixly_correct, read_all_stdin, write_stdout_checked,
};

const CHECK_ORDER_VAL: i32 = 128;
const NOCHECK_ORDER_VAL: i32 = 129;
const OUTPUT_DELIM_VAL: i32 = 130;
const TOTAL_VAL: i32 = 131;

const SPECS: [OptSpec<'static>; 8] = [
    OptSpec {
        long: "",
        short: Some(b'1'),
        arg_kind: OptArgKind::None,
        val: b'1' as i32,
    },
    OptSpec {
        long: "",
        short: Some(b'2'),
        arg_kind: OptArgKind::None,
        val: b'2' as i32,
    },
    OptSpec {
        long: "",
        short: Some(b'3'),
        arg_kind: OptArgKind::None,
        val: b'3' as i32,
    },
    OptSpec {
        long: "check-order",
        short: None,
        arg_kind: OptArgKind::None,
        val: CHECK_ORDER_VAL,
    },
    OptSpec {
        long: "nocheck-order",
        short: None,
        arg_kind: OptArgKind::None,
        val: NOCHECK_ORDER_VAL,
    },
    OptSpec {
        long: "output-delimiter",
        short: None,
        arg_kind: OptArgKind::Required,
        val: OUTPUT_DELIM_VAL,
    },
    OptSpec {
        long: "total",
        short: None,
        arg_kind: OptArgKind::None,
        val: TOTAL_VAL,
    },
    OptSpec {
        long: "zero-terminated",
        short: Some(b'z'),
        arg_kind: OptArgKind::None,
        val: b'z' as i32,
    },
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum CheckOrder {
    Default,
    Enabled,
    Disabled,
}

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " [OPTION]... FILE1 FILE2\n",
            "Compare sorted files FILE1 and FILE2 line by line.\n\n",
            "When FILE1 or FILE2 is -, read standard input.\n\n",
            "With no options, produce three-column output.  Column one contains\n",
            "lines unique to FILE1, column two contains lines unique to FILE2,\n",
            "and column three contains lines common to both files.\n",
            "  -1     suppress column 1 (lines unique to FILE1)\n",
            "  -2     suppress column 2 (lines unique to FILE2)\n",
            "  -3     suppress column 3 (lines that appear in both files)\n",
            "      --check-order\n",
            "         check that the input is correctly sorted,\n",
            "         even if all input lines are pairable\n",
            "      --nocheck-order\n",
            "         do not check that the input is correctly sorted\n",
            "      --output-delimiter=STR\n",
            "         separate columns with STR\n",
            "      --total\n",
            "         output a summary\n",
            "  -z, --zero-terminated\n",
            "         line delimiter is NUL, not newline\n",
        )
        .as_bytes(),
    );
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    out.extend_from_slice(
        concat!(
            "\n",
            "Comparisons honor the rules specified by 'LC_COLLATE'.\n\n",
            "Examples:\n  ",
        )
        .as_bytes(),
    );
    out.extend_from_slice(program_name);
    out.extend_from_slice(b" -12 file1 file2  Print only lines present in both file1 and file2.\n  ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(b" -3 file1 file2  Print lines in file1 not in file2, and vice versa.\n");
    append_ancillary_info(&mut out, "comm");
    out
}

fn split_lines_delim(data: &[u8], delim: u8) -> Vec<&[u8]> {
    let mut lines = Vec::new();
    let mut start = 0usize;
    while start < data.len() {
        if let Some(pos) = data[start..].iter().position(|&b| b == delim) {
            lines.push(&data[start..start + pos]);
            start += pos + 1;
        } else {
            lines.push(&data[start..]);
            break;
        }
    }
    lines
}

fn check_line_order(
    prev: &[u8],
    cur: &[u8],
    whatfile: usize,
    mode: CheckOrder,
    seen_unpairable: bool,
    issued: &mut [bool; 2],
    program_name: &[u8],
    sys: &mut dyn Sys,
) -> bool {
    if mode != CheckOrder::Disabled && (mode == CheckOrder::Enabled || seen_unpairable) {
        if !issued[whatfile - 1] && prev > cur {
            let msg = format!("file {whatfile} is not in sorted order");
            emit_stderr(sys, &format_error(program_name, None, msg.as_bytes()));
            issued[whatfile - 1] = true;
            if mode == CheckOrder::Enabled {
                return false;
            }
        }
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

    let mut only_1 = true;
    let mut only_2 = true;
    let mut both = true;
    let mut delim = b'\n';
    let mut check_order = CheckOrder::Default;
    let mut col_sep: Option<&[u8]> = None;
    let mut total_option = false;

    for ev in &parsed.events {
        match *ev {
            OptEvent::Option { val, .. } if val == b'1' as i32 => only_1 = false,
            OptEvent::Option { val, .. } if val == b'2' as i32 => only_2 = false,
            OptEvent::Option { val, .. } if val == b'3' as i32 => both = false,
            OptEvent::Option { val, .. } if val == b'z' as i32 => delim = 0,
            OptEvent::Option { val, .. } if val == CHECK_ORDER_VAL => {
                check_order = CheckOrder::Enabled;
            }
            OptEvent::Option { val, .. } if val == NOCHECK_ORDER_VAL => {
                check_order = CheckOrder::Disabled;
            }
            OptEvent::Option { val, arg } if val == OUTPUT_DELIM_VAL => {
                let s = arg.unwrap_or_default();
                if let Some(prev) = col_sep {
                    if prev != s {
                        emit_stderr(
                            sys,
                            &format_error(
                                program_name,
                                None,
                                b"multiple output delimiters specified",
                            ),
                        );
                        return 1;
                    }
                }
                col_sep = Some(s);
            }
            OptEvent::Option { val, .. } if val == TOTAL_VAL => total_option = true,
            OptEvent::Help => {
                let text = help_text(program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Version => {
                let text = format_version("comm", &["Richard M. Stallman", "David MacKenzie"]);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            _ => {}
        }
    }

    if parsed.operands.is_empty() {
        emit_stderr(sys, &format_missing_operand(program_name));
        return 1;
    }
    if parsed.operands.len() == 1 {
        emit_stderr(
            sys,
            &format_missing_operand_after(program_name, parsed.operands[0], locale),
        );
        return 1;
    }
    if parsed.operands.len() > 2 {
        emit_stderr(
            sys,
            &format_extra_operand(program_name, parsed.operands[2], locale),
        );
        return 1;
    }

    let sep: &[u8] = match col_sep {
        None => b"\t",
        Some([]) => b"\0",
        Some(s) => s,
    };

    let f1 = parsed.operands[0];
    let f2 = parsed.operands[1];

    let data1 = if f1 == b"-" {
        match read_all_stdin(sys) {
            Ok(d) => d,
            Err(errno) => {
                emit_stderr(
                    sys,
                    &format_error(program_name, Some(errno), &quote_shell_escape(f1, locale)),
                );
                return 1;
            }
        }
    } else {
        match sys.read_file(f1) {
            Ok(d) => d,
            Err(errno) => {
                emit_stderr(
                    sys,
                    &format_error(program_name, Some(errno), &quote_shell_escape(f1, locale)),
                );
                return 1;
            }
        }
    };

    let data2 = if f2 == b"-" {
        if f1 == b"-" {
            Vec::new()
        } else {
            match read_all_stdin(sys) {
                Ok(d) => d,
                Err(errno) => {
                    emit_stderr(
                        sys,
                        &format_error(program_name, Some(errno), &quote_shell_escape(f2, locale)),
                    );
                    return 1;
                }
            }
        }
    } else {
        match sys.read_file(f2) {
            Ok(d) => d,
            Err(errno) => {
                emit_stderr(
                    sys,
                    &format_error(program_name, Some(errno), &quote_shell_escape(f2, locale)),
                );
                return 1;
            }
        }
    };

    let both_stdin = f1 == b"-" && f2 == b"-";
    let lines1 = split_lines_delim(&data1, delim);
    let lines2 = if both_stdin {
        Vec::new()
    } else {
        split_lines_delim(&data2, delim)
    };

    let mut shared_idx = 0usize;
    let mut i1 = 0usize;
    let mut i2 = if both_stdin {
        shared_idx = 2.min(lines1.len());
        1usize
    } else {
        0usize
    };
    let get1 = |idx: usize| -> Option<&[u8]> { lines1.get(idx).copied() };
    let get2 = |idx: usize| -> Option<&[u8]> {
        if both_stdin {
            lines1.get(idx).copied()
        } else {
            lines2.get(idx).copied()
        }
    };
    let mut prev1: Option<&[u8]> = None;
    let mut prev2: Option<&[u8]> = None;
    let mut seen_unpairable = false;
    let mut issued = [false; 2];
    let mut total = [0u64; 3];
    let mut out = Vec::new();

    while get1(i1).is_some() || get2(i2).is_some() {
        let ord = match (get1(i1), get2(i2)) {
            (None, Some(_)) => core::cmp::Ordering::Greater,
            (Some(_), None) => core::cmp::Ordering::Less,
            (Some(a), Some(b)) => a.cmp(b),
            (None, None) => break,
        };

        match ord {
            core::cmp::Ordering::Equal => {
                total[2] += 1;
                if both {
                    if only_1 {
                        out.extend_from_slice(sep);
                    }
                    if only_2 {
                        out.extend_from_slice(sep);
                    }
                    out.extend_from_slice(get2(i2).unwrap_or(b""));
                    out.push(delim);
                }
            }
            core::cmp::Ordering::Less => {
                seen_unpairable = true;
                total[0] += 1;
                if only_1 {
                    out.extend_from_slice(get1(i1).unwrap_or(b""));
                    out.push(delim);
                }
            }
            core::cmp::Ordering::Greater => {
                seen_unpairable = true;
                total[1] += 1;
                if only_2 {
                    if only_1 {
                        out.extend_from_slice(sep);
                    }
                    out.extend_from_slice(get2(i2).unwrap_or(b""));
                    out.push(delim);
                }
            }
        }

        let step1 = ord != core::cmp::Ordering::Greater;
        let step2 = ord != core::cmp::Ordering::Less;

        if step1 {
            if let Some(cur) = get1(i1) {
                if both_stdin {
                    i1 = shared_idx;
                    shared_idx += 1;
                } else {
                    i1 += 1;
                }
                if let Some(next) = get1(i1) {
                    if !check_line_order(
                        cur,
                        next,
                        1,
                        check_order,
                        seen_unpairable,
                        &mut issued,
                        program_name,
                        sys,
                    ) {
                        if !out.is_empty() {
                            let _ = write_stdout_checked(sys, program_name, &out, 1);
                        }
                        return 1;
                    }
                } else if let Some(p) = prev1 {
                    if !check_line_order(
                        p,
                        cur,
                        1,
                        check_order,
                        seen_unpairable,
                        &mut issued,
                        program_name,
                        sys,
                    ) {
                        if !out.is_empty() {
                            let _ = write_stdout_checked(sys, program_name, &out, 1);
                        }
                        return 1;
                    }
                }
                prev1 = Some(cur);
            }
        }

        if step2 {
            if let Some(cur) = get2(i2) {
                if both_stdin {
                    i2 = shared_idx;
                    shared_idx += 1;
                } else {
                    i2 += 1;
                }
                if let Some(next) = get2(i2) {
                    if !check_line_order(
                        cur,
                        next,
                        2,
                        check_order,
                        seen_unpairable,
                        &mut issued,
                        program_name,
                        sys,
                    ) {
                        if !out.is_empty() {
                            let _ = write_stdout_checked(sys, program_name, &out, 1);
                        }
                        return 1;
                    }
                } else if let Some(p) = prev2 {
                    if !check_line_order(
                        p,
                        cur,
                        2,
                        check_order,
                        seen_unpairable,
                        &mut issued,
                        program_name,
                        sys,
                    ) {
                        if !out.is_empty() {
                            let _ = write_stdout_checked(sys, program_name, &out, 1);
                        }
                        return 1;
                    }
                }
                prev2 = Some(cur);
            }
        }
    }

    if total_option {
        out.extend_from_slice(format!("{}", total[0]).as_bytes());
        out.extend_from_slice(sep);
        out.extend_from_slice(format!("{}", total[1]).as_bytes());
        out.extend_from_slice(sep);
        out.extend_from_slice(format!("{}", total[2]).as_bytes());
        out.extend_from_slice(sep);
        out.extend_from_slice(b"total");
        out.push(delim);
    }

    if !out.is_empty() {
        if let Err(code) = write_stdout_checked(sys, program_name, &out, 1) {
            return code;
        }
    }

    if issued[0] || issued[1] {
        emit_stderr(
            sys,
            &format_error(program_name, None, b"input is not in sorted order"),
        );
        return 1;
    }

    0
}
