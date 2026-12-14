// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::argmatch::{argmatch, format_argmatch_error};
use rustbox_core::diag::{format_error, format_quoteaf, format_version};
use rustbox_core::getopt::{GetoptMode, OptEvent, OptSpec};
use rustbox_core::locale::LocaleKind;
use rustbox_core::posixtm::{parse_posixtime, utc_year_from_epoch};
use rustbox_core::quote::quote_locale;
use rustbox_core::tz_datetime::{TzRule, load_tz_rule, parse_gnu_datetime_debug};
use rustbox_sys::primitives::Sys;

use crate::common::{
    current_locale, emit_err, emit_stderr, emit_stdout_exit, err_try_help, gnu_help,
};

const CH_ATIME: u8 = 1;
const CH_MTIME: u8 = 2;
const OPT_TIME: i32 = 256;
const UTIME_NOW: i64 = 0x3fff_ffff;
const UTIME_OMIT: i64 = 0x3fff_fffe;

const TIME_MAP: [(&[u8], u8); 5] = [
    (b"atime", CH_ATIME),
    (b"access", CH_ATIME),
    (b"use", CH_ATIME),
    (b"mtime", CH_MTIME),
    (b"modify", CH_MTIME),
];

const SPECS: [OptSpec<'static>; 9] = [
    OptSpec::long_req("time", OPT_TIME),
    OptSpec::flag("no-create", b'c'),
    OptSpec::req("date", b'd'),
    OptSpec::req("reference", b'r'),
    OptSpec::flag("no-dereference", b'h'),
    OptSpec::short_flag(b'a'),
    OptSpec::short_flag(b'f'),
    OptSpec::short_flag(b'm'),
    OptSpec::short_req(b't'),
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    gnu_help(
        program_name,
        concat!(
            " [OPTION]... FILE...\n",
            "Update the access and modification times of each FILE to the current time.\n\n",
            "A FILE argument that does not exist is created empty, unless -c or -h\n",
            "is supplied.\n\n",
            "A FILE argument string of - is handled specially and causes touch to\n",
            "change the times of the file associated with standard output.\n\n",
            "Mandatory arguments to long options are mandatory for short options too.\n",
            "  -a\n         change only the access time\n",
            "  -c, --no-create\n         do not create any files\n",
            "  -d, --date=STRING\n         parse STRING and use it instead of current time\n",
            "  -f\n         (ignored)\n",
            "  -h, --no-dereference\n         affect each symbolic link instead of any referenced file;\n",
            "         useful only on systems that can change the timestamps of a symlink\n",
            "  -m\n         change only the modification time\n",
            "  -r, --reference=FILE\n         use this file's times instead of current time\n",
            "  -t [[CC]YY]MMDDhhmm[.ss]\n         use specified time instead of current time,\n",
            "         with a date-time format that differs from -d's\n",
            "      --time=WORD\n         specify which time to change:\n",
            "         access time (-a): 'access', 'atime', 'use';\n",
            "         modification time (-m): 'modify', 'mtime'\n",
        )
        .as_bytes(),
        b"",
        "touch",
    )
}

fn posix2_version(sys: &Sys) -> i64 {
    sys.env_var(b"_POSIX2_VERSION")
        .and_then(|v| core::str::from_utf8(&v).ok()?.parse::<i64>().ok())
        .unwrap_or(200809)
}

fn emit_bad_date(sys: &mut Sys, prog: &[u8], raw: &[u8], locale: LocaleKind) -> i32 {
    let mut msg = Vec::from(&b"invalid date format "[..]);
    msg.extend_from_slice(&quote_locale(raw, locale));
    emit_err(sys, prog, None, &msg)
}

#[allow(clippy::too_many_arguments)]
fn touch_one(
    program_name: &[u8],
    file: &[u8],
    change_times: u8,
    no_create: bool,
    no_dereference: bool,
    amtime_now: bool,
    mut t: [(i64, i64); 2],
    locale: LocaleKind,
    sys: &mut Sys,
) -> bool {
    if change_times != (CH_ATIME | CH_MTIME) {
        t[usize::from(change_times != CH_MTIME)].1 = UTIME_OMIT;
    }
    match sys.touch_time(file, !no_dereference, (!amtime_now).then_some(t)) {
        Ok(()) => true,
        Err(2) if no_create => true,
        Err(9) if no_create && file == b"-" => true,
        Err(e) => {
            let mut msg = Vec::from(b"setting times of ");
            msg.extend_from_slice(&format_quoteaf(file, locale));
            emit_stderr(sys, &format_error(program_name, Some(e), &msg));
            false
        }
    }
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut Sys) -> i32 {
    let locale = current_locale(sys);
    let parsed = parse_cli_or_ret!(program_name, args, &SPECS, GetoptMode::Permute, locale, 1, sys);

    let (mut change_times, mut no_create, mut use_ref, mut no_dereference, mut date_set) =
        (0u8, false, false, false, false);
    let mut ref_file: &[u8] = b"";
    let mut flex_date: Option<&[u8]> = None;
    let mut newtime = [(0i64, 0i64); 2];

    let (now_sec, now_nsec) = match Sys::wall_time() {
        Ok(t) => t,
        Err(e) => return emit_err(sys, program_name, Some(e), b"read clock"),
    };
    let env_tz = match sys.env_var(b"TZ") {
        Some(spec) => load_tz_rule(&spec, &mut |p| Sys::timezone_bytes(p).ok()),
        None => Sys::timezone_bytes(b"/etc/localtime").map_or_else(|_| TzRule::utc(), |b| TzRule::from_env_or_zoneinfo(b"localtime", Some(&b))),
    };
    let current_year = utc_year_from_epoch(now_sec + i64::from(env_tz.resolve_utc(now_sec).0));

    for ev in &parsed.events {
        match *ev {
            OptEvent::Option { val, .. } if val == b'a' as i32 => change_times |= CH_ATIME,
            OptEvent::Option { val, .. } if val == b'c' as i32 => no_create = true,
            OptEvent::Option { val, arg } if val == b'd' as i32 => flex_date = arg,
            OptEvent::Option { val, .. } if val == b'h' as i32 => no_dereference = true,
            OptEvent::Option { val, .. } if val == b'm' as i32 => change_times |= CH_MTIME,
            OptEvent::Option { val, arg } if val == b'r' as i32 => {
                use_ref = true;
                ref_file = arg.unwrap_or_default();
            }
            OptEvent::Option { val, arg } if val == b't' as i32 => {
                let stamp = arg.unwrap_or_default();
                let Some(sec) = parse_posixtime(stamp, current_year, false, false, true, true) else {
                    return emit_bad_date(sys, program_name, stamp, locale);
                };
                let Ok((sec, _, _, _)) = env_tz.local_to_utc(sec, None) else {
                    emit_stderr(sys, b"touch: invalid local timestamp\n");
                    return 1;
                };
                newtime = [(sec, 0), (sec, 0)];
                date_set = true;
            }
            OptEvent::Option { val, arg } if val == OPT_TIME => {
                let word = arg.unwrap_or_default();
                match argmatch(word, &TIME_MAP) {
                    Ok(mask) => change_times |= mask,
                    Err(e) => {
                        emit_stderr(sys, &format_argmatch_error(program_name, b"--time", word, &TIME_MAP, e, locale));
                        return 1;
                    }
                }
            }
            OptEvent::Help => return emit_stdout_exit(sys, program_name, &help_text(program_name), 1),
            OptEvent::Version => {
                let text = format_version(
                    "touch",
                    &["Paul Rubin", "Arnold Robbins", "Jim Kingdon", "David MacKenzie", "Randy Smith"],
                );
                return emit_stdout_exit(sys, program_name, &text, 1);
            }
            _ => {}
        }
    }

    if change_times == 0 {
        change_times = CH_ATIME | CH_MTIME;
    }
    if date_set && (use_ref || flex_date.is_some()) {
        return err_try_help(sys, program_name, b"cannot specify times from more than one source");
    }

    let parse_dt = |d_arg: &[u8], base_s: i64, base_ns: i64| {
        parse_gnu_datetime_debug(d_arg, base_s, base_ns, &env_tz, &mut |p| Sys::timezone_bytes(p).ok(), false)
    };

    if use_ref {
        let st = match Sys::reference_stat(ref_file, !no_dereference) {
            Ok(s) => s,
            Err(errno) => {
                let mut msg = Vec::from(&b"failed to get attributes of "[..]);
                msg.extend_from_slice(&format_quoteaf(ref_file, locale));
                return emit_err(sys, program_name, Some(errno), &msg);
            }
        };
        newtime = [(st.st_atime, st.st_atime_nsec), (st.st_mtime, st.st_mtime_nsec)];
        date_set = true;
        if let Some(d_arg) = flex_date {
            for (slot, bit) in [(0usize, CH_ATIME), (1usize, CH_MTIME)] {
                if (change_times & bit) != 0 {
                    let Ok(p) = parse_dt(d_arg, newtime[slot].0, newtime[slot].1) else {
                        return emit_bad_date(sys, program_name, d_arg, locale);
                    };
                    newtime[slot] = (p.sec, p.nsec);
                }
            }
        }
    } else if let Some(d_arg) = flex_date {
        let Ok(p) = parse_dt(d_arg, now_sec, now_nsec) else {
            return emit_bad_date(sys, program_name, d_arg, locale);
        };
        newtime = [(p.sec, p.nsec), (p.sec, p.nsec)];
        date_set = !(change_times == (CH_ATIME | CH_MTIME) && p.is_now);
    }

    let mut operands = parsed.operands.as_slice();
    if !date_set && operands.len() >= 2 && posix2_version(sys) < 200_112
        && let Some(sec) = parse_posixtime(operands[0], current_year, true, true, false, false)
    {
        let Ok((sec, _, _, _)) = env_tz.local_to_utc(sec, None) else {
            emit_stderr(sys, b"touch: invalid local timestamp\n");
            return 1;
        };
        newtime = [(sec, 0), (sec, 0)];
        date_set = true;
        operands = &operands[1..];
    }

    let mut amtime_now = false;
    if !date_set {
        if change_times == (CH_ATIME | CH_MTIME) {
            amtime_now = true;
        } else {
            newtime = [(0, UTIME_NOW), (0, UTIME_NOW)];
        }
    }
    if operands.is_empty() {
        return err_try_help(sys, program_name, b"missing file operand");
    }
    if let Err(e) = sys.touch_inputs(operands, !no_create && !no_dereference, !no_dereference) {
        emit_stderr(sys, e.as_bytes());
        return 1;
    }
    let mut ok = true;
    for &file in operands {
        ok = touch_one(program_name, file, change_times, no_create, no_dereference, amtime_now, newtime, locale, sys) && ok;
    }
    i32::from(!ok)
}
