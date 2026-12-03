// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::argmatch::{argmatch, format_argmatch_error};
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info, append_try_help,
    format_error, format_quoteaf, format_version,
};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::locale::LocaleKind;
use rustbox_core::posixtm::{parse_posixtime, utc_year_from_epoch};
use rustbox_core::quote::quote_locale;
use rustbox_core::tz_datetime::{TzRule, load_tz_rule, parse_gnu_datetime};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const CH_ATIME: u8 = 1;
const CH_MTIME: u8 = 2;
const OPT_TIME: i32 = 256;

const UTIME_NOW: i64 = 0x3fff_ffff;
const UTIME_OMIT: i64 = 0x3fff_fffe;

const S_IFMT: u32 = 0o170000;
const S_IFDIR: u32 = 0o040000;
const ENOENT: i32 = 2;
const EBADF: i32 = 9;
const EEXIST: i32 = 17;
const EISDIR: i32 = 21;
const EINVAL: i32 = 22;

const TIME_MAP: [(&[u8], u8); 5] = [
    (b"atime", CH_ATIME),
    (b"access", CH_ATIME),
    (b"use", CH_ATIME),
    (b"mtime", CH_MTIME),
    (b"modify", CH_MTIME),
];

const SPECS: [OptSpec<'static>; 9] = [
    OptSpec { long: "time", short: None, arg_kind: OptArgKind::Required, val: OPT_TIME },
    OptSpec { long: "no-create", short: Some(b'c'), arg_kind: OptArgKind::None, val: b'c' as i32 },
    OptSpec { long: "date", short: Some(b'd'), arg_kind: OptArgKind::Required, val: b'd' as i32 },
    OptSpec { long: "reference", short: Some(b'r'), arg_kind: OptArgKind::Required, val: b'r' as i32 },
    OptSpec { long: "no-dereference", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
    OptSpec { long: "", short: Some(b'a'), arg_kind: OptArgKind::None, val: b'a' as i32 },
    OptSpec { long: "", short: Some(b'f'), arg_kind: OptArgKind::None, val: b'f' as i32 },
    OptSpec { long: "", short: Some(b'm'), arg_kind: OptArgKind::None, val: b'm' as i32 },
    OptSpec { long: "", short: Some(b't'), arg_kind: OptArgKind::Required, val: b't' as i32 },
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " [OPTION]... FILE...\n",
            "Update the access and modification times of each FILE to the current time.\n\n",
            "A FILE argument that does not exist is created empty, unless -c or -h\n",
            "is supplied.\n\n",
            "A FILE argument string of - is handled specially and causes touch to\n",
            "change the times of the file associated with standard output.\n\n",
            "Mandatory arguments to long options are mandatory for short options too.\n",
            "  -a\n",
            "         change only the access time\n",
            "  -c, --no-create\n",
            "         do not create any files\n",
            "  -d, --date=STRING\n",
            "         parse STRING and use it instead of current time\n",
            "  -f\n",
            "         (ignored)\n",
            "  -h, --no-dereference\n",
            "         affect each symbolic link instead of any referenced file;\n",
            "         useful only on systems that can change the timestamps of a symlink\n",
            "  -m\n",
            "         change only the modification time\n",
            "  -r, --reference=FILE\n",
            "         use this file's times instead of current time\n",
            "  -t [[CC]YY]MMDDhhmm[.ss]\n",
            "         use specified time instead of current time,\n",
            "         with a date-time format that differs from -d's\n",
            "      --time=WORD\n",
            "         specify which time to change:\n",
            "         access time (-a): 'access', 'atime', 'use';\n",
            "         modification time (-m): 'modify', 'mtime'\n",
        )
        .as_bytes(),
    );
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    append_ancillary_info(&mut out, "touch");
    out
}

fn posix2_version(sys: &dyn Sys) -> i64 {
    sys.env_var(b"_POSIX2_VERSION")
        .and_then(|v| core::str::from_utf8(&v).ok()?.parse::<i64>().ok())
        .unwrap_or(200809)
}

fn touch_one(
    program_name: &[u8],
    file: &[u8],
    change_times: u8,
    no_create: bool,
    no_dereference: bool,
    amtime_now: bool,
    newtime: [(i64, i64); 2],
    locale: LocaleKind,
    sys: &mut dyn Sys,
) -> bool {
    let mut fd: Option<i32> = None;
    let mut open_errno = 0i32;

    if file == b"-" {
        fd = Some(1);
    } else if !(no_create || no_dereference) {
        match sys.open_truncate_target(file, false) {
            Ok(opened) => fd = Some(opened),
            Err(e) => open_errno = e,
        }
    }

    let mut t = newtime;
    if change_times != (CH_ATIME | CH_MTIME) {
        if change_times == CH_MTIME {
            t[0].1 = UTIME_OMIT;
        } else {
            t[1].1 = UTIME_OMIT;
        }
    }

    let times_opt = if amtime_now { None } else { Some(t) };
    let utime_res = if file == b"-" {
        sys.utimensat_path(Some(1), None, times_opt, false)
    } else if let Some(opened_fd) = fd {
        sys.utimensat_path(Some(opened_fd), None, times_opt, false)
    } else {
        sys.utimensat_path(None, Some(file), times_opt, no_dereference)
    };
    let utime_errno = match utime_res {
        Ok(()) => 0,
        Err(e) => e,
    };

    if let Some(opened_fd) = fd {
        if opened_fd != 1 {
            if let Err(e) = sys.close_fd(opened_fd) {
                let mut msg = Vec::from(&b"failed to close "[..]);
                msg.extend_from_slice(&format_quoteaf(file, locale));
                emit_stderr(sys, &format_error(program_name, Some(e), &msg));
                return false;
            }
        } else if utime_errno == EBADF && no_create {
            return true;
        }
    }

    if utime_errno != 0 {
        let is_dir_open_err = open_errno == EISDIR
            || ((open_errno == EINVAL || open_errno == EEXIST)
                && sys
                    .stat(file, true)
                    .is_ok_and(|st| (st.mode & S_IFMT) == S_IFDIR));
        if open_errno != 0 && !is_dir_open_err {
            let mut msg = Vec::from(&b"cannot touch "[..]);
            msg.extend_from_slice(&format_quoteaf(file, locale));
            emit_stderr(sys, &format_error(program_name, Some(open_errno), &msg));
        } else {
            if no_create && utime_errno == ENOENT {
                return true;
            }
            let mut msg = Vec::from(&b"setting times of "[..]);
            msg.extend_from_slice(&format_quoteaf(file, locale));
            emit_stderr(sys, &format_error(program_name, Some(utime_errno), &msg));
        }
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

    let mut change_times: u8 = 0;
    let mut no_create = false;
    let mut use_ref = false;
    let mut no_dereference = false;
    let mut ref_file: &[u8] = b"";
    let mut flex_date: Option<&[u8]> = None;
    let mut date_set = false;
    let mut newtime = [(0i64, 0i64); 2];

    let (now_sec, now_nsec) = sys.clock_realtime_timespec().unwrap_or((0, 0));
    let current_year = utc_year_from_epoch(now_sec);

    for ev in &parsed.events {
        match *ev {
            OptEvent::Option { val, .. } if val == b'a' as i32 => change_times |= CH_ATIME,
            OptEvent::Option { val, .. } if val == b'c' as i32 => no_create = true,
            OptEvent::Option { val, arg } if val == b'd' as i32 => flex_date = arg,
            OptEvent::Option { val, .. } if val == b'f' as i32 => {}
            OptEvent::Option { val, .. } if val == b'h' as i32 => no_dereference = true,
            OptEvent::Option { val, .. } if val == b'm' as i32 => change_times |= CH_MTIME,
            OptEvent::Option { val, arg } if val == b'r' as i32 => {
                use_ref = true;
                ref_file = arg.unwrap_or_default();
            }
            OptEvent::Option { val, arg } if val == b't' as i32 => {
                let stamp = arg.unwrap_or_default();
                let Some(sec) = parse_posixtime(stamp, current_year, false, false, true, true) else {
                    let mut msg = Vec::from(&b"invalid date format "[..]);
                    msg.extend_from_slice(&quote_locale(stamp, locale));
                    emit_stderr(sys, &format_error(program_name, None, &msg));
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
                        emit_stderr(
                            sys,
                            &format_argmatch_error(
                                program_name,
                                b"--time",
                                word,
                                &TIME_MAP,
                                e,
                                locale,
                            ),
                        );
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
                let text = format_version(
                    "touch",
                    &[
                        "Paul Rubin",
                        "Arnold Robbins",
                        "Jim Kingdon",
                        "David MacKenzie",
                        "Randy Smith",
                    ],
                );
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            _ => {}
        }
    }

    if change_times == 0 {
        change_times = CH_ATIME | CH_MTIME;
    }

    if date_set && (use_ref || flex_date.is_some()) {
        let mut msg = format_error(
            program_name,
            None,
            b"cannot specify times from more than one source",
        );
        append_try_help(&mut msg, program_name);
        emit_stderr(sys, &msg);
        return 1;
    }

    let env_tz = match sys.env_var(b"TZ") {
        Some(spec) => load_tz_rule(&spec, &mut |p| sys.read_file(p).ok()),
        None => match sys.read_file(b"/etc/localtime") {
            Ok(bytes) => TzRule::from_env_or_zoneinfo(b"localtime", Some(&bytes)),
            Err(_) => TzRule::utc(),
        },
    };

    if use_ref {
        let st = match sys.stat(ref_file, !no_dereference) {
            Ok(s) => s,
            Err(errno) => {
                let mut msg = Vec::from(&b"failed to get attributes of "[..]);
                msg.extend_from_slice(&format_quoteaf(ref_file, locale));
                emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                return 1;
            }
        };
        newtime = [(st.atime_sec, st.atime_nsec), (st.mtime_sec, st.mtime_nsec)];
        date_set = true;
        if let Some(d_arg) = flex_date {
            if (change_times & CH_ATIME) != 0 {
                let pres =
                    parse_gnu_datetime(d_arg, newtime[0].0, newtime[0].1, &env_tz, &mut |p| {
                        sys.read_file(p).ok()
                    });
                let Ok(parsed_dt) = pres else {
                    let mut msg = Vec::from(&b"invalid date format "[..]);
                    msg.extend_from_slice(&quote_locale(d_arg, locale));
                    emit_stderr(sys, &format_error(program_name, None, &msg));
                    return 1;
                };
                newtime[0] = (parsed_dt.sec, parsed_dt.nsec);
            }
            if (change_times & CH_MTIME) != 0 {
                let pres =
                    parse_gnu_datetime(d_arg, newtime[1].0, newtime[1].1, &env_tz, &mut |p| {
                        sys.read_file(p).ok()
                    });
                let Ok(parsed_dt) = pres else {
                    let mut msg = Vec::from(&b"invalid date format "[..]);
                    msg.extend_from_slice(&quote_locale(d_arg, locale));
                    emit_stderr(sys, &format_error(program_name, None, &msg));
                    return 1;
                };
                newtime[1] = (parsed_dt.sec, parsed_dt.nsec);
            }
        }
    } else if let Some(d_arg) = flex_date {
        let pres = parse_gnu_datetime(d_arg, now_sec, now_nsec, &env_tz, &mut |p| {
            sys.read_file(p).ok()
        });
        let Ok(parsed_dt) = pres else {
            let mut msg = Vec::from(&b"invalid date format "[..]);
            msg.extend_from_slice(&quote_locale(d_arg, locale));
            emit_stderr(sys, &format_error(program_name, None, &msg));
            return 1;
        };
        newtime = [(parsed_dt.sec, parsed_dt.nsec), (parsed_dt.sec, parsed_dt.nsec)];
        date_set = !(change_times == (CH_ATIME | CH_MTIME) && parsed_dt.is_now);
    }

    let mut operands = parsed.operands.as_slice();
    if !date_set && operands.len() >= 2 && posix2_version(sys) < 200_112 {
        if let Some(sec) = parse_posixtime(operands[0], current_year, true, true, false, false) {
            newtime = [(sec, 0), (sec, 0)];
            date_set = true;
            operands = &operands[1..];
        }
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
        let mut msg = format_error(program_name, None, b"missing file operand");
        append_try_help(&mut msg, program_name);
        emit_stderr(sys, &msg);
        return 1;
    }

    let mut ok = true;
    for &file in operands {
        ok = touch_one(
            program_name,
            file,
            change_times,
            no_create,
            no_dereference,
            amtime_now,
            newtime,
            locale,
            sys,
        ) && ok;
    }
    if ok { 0 } else { 1 }
}
