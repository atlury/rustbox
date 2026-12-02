// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info, format_error,
    format_extra_operand, format_version,
};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::locale::LocaleKind;
use rustbox_core::quote::quote_with_style;
use rustbox_core::utmp::{
    UTMP_BOOT_TIME, UTMP_USER_PROCESS, hms_utc, parse_proc_loadavg, parse_proc_uptime_secs,
    parse_utmp_records, unix_to_ymd_hms_utc,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const SPECS: [OptSpec<'static>; 6] = [
    OptSpec { long: "container", short: Some(b'c'), arg_kind: OptArgKind::None, val: b'c' as i32 },
    OptSpec { long: "pretty", short: Some(b'p'), arg_kind: OptArgKind::None, val: b'p' as i32 },
    OptSpec { long: "raw", short: Some(b'r'), arg_kind: OptArgKind::None, val: b'r' as i32 },
    OptSpec { long: "since", short: Some(b's'), arg_kind: OptArgKind::None, val: b's' as i32 },
    OptSpec { long: "help", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
    OptSpec { long: "version", short: Some(b'V'), arg_kind: OptArgKind::None, val: b'V' as i32 },
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(concat!(
        " [OPTION]... [FILE]\n",
        "Print the current time, the length of time the system has been up,\n",
        "the number of users on the system, and the average number of jobs\n",
        "in the run queue over the last 1, 5 and 15 minutes.  Processes in\n",
        "an uninterruptible sleep state also contribute to the load average.\n",
        "If FILE is not specified, use /var/run/utmp.  /var/log/wtmp as FILE is common.\n\n",
    ).as_bytes());
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    append_ancillary_info(&mut out, "uptime");
    out
}

fn decimal_comma(sys: &dyn Sys) -> bool {
    let val = sys
        .env_var(b"LC_ALL")
        .filter(|v| !v.is_empty())
        .or_else(|| sys.env_var(b"LC_NUMERIC").filter(|v| !v.is_empty()))
        .or_else(|| sys.env_var(b"LANG").filter(|v| !v.is_empty()));
    let Some(loc) = val else {
        return false;
    };
    loc.starts_with(b"fr_") || loc.starts_with(b"tr_") || loc.starts_with(b"sv_")
}

fn parse_proc_uptime_f64(bytes: &[u8]) -> Option<f64> {
    let text = core::str::from_utf8(bytes).ok()?;
    let first = text.split_ascii_whitespace().next()?;
    first.parse::<f64>().ok().filter(|v| v.is_finite() && *v >= 0.0)
}

fn container_uptime_f64(sys: &dyn Sys) -> Option<f64> {
    let stat = sys.read_file(b"/proc/1/stat").ok()?;
    let s = core::str::from_utf8(&stat).ok()?;
    let rparen = s.rfind(')')?;
    let start_ticks: u64 = s[rparen + 1..]
        .split_ascii_whitespace()
        .nth(19)?
        .parse()
        .ok()?;
    let start_secs = (start_ticks as f64) / 100.0;
    let boot_secs = if let Ok((sec, nsec)) = sys.clock_boottime_timespec() {
        (sec as f64) + (nsec as f64) * 1.0e-9
    } else if let Ok(proc_up) = sys.read_file(b"/proc/uptime") {
        parse_proc_uptime_f64(&proc_up)?
    } else {
        return None;
    };
    Some((boot_secs - start_secs).max(0.0))
}

fn format_pretty_uptime(uptime_secs: i64) -> Vec<u8> {
    const SECS_IN_DECADE: i64 = 60 * 60 * 24 * 365 * 10;
    const SECS_IN_YEAR: i64 = 60 * 60 * 24 * 365;
    const SECS_IN_WEEK: i64 = 60 * 60 * 24 * 7;
    const SECS_IN_DAY: i64 = 60 * 60 * 24;

    let mut rem = uptime_secs.max(0);
    let decades = rem / SECS_IN_DECADE;
    rem %= SECS_IN_DECADE;
    let years = rem / SECS_IN_YEAR;
    rem %= SECS_IN_YEAR;
    let weeks = rem / SECS_IN_WEEK;
    rem %= SECS_IN_WEEK;
    let days = rem / SECS_IN_DAY;
    rem %= SECS_IN_DAY;
    let hours = rem / 3600;
    rem %= 3600;
    let minutes = rem / 60;

    let mut parts: Vec<alloc::string::String> = Vec::new();
    let mut push_part = |val: i64, sing: &str, plur: &str| {
        parts.push(format!("{val} {}", if val == 1 { sing } else { plur }));
    };
    if decades > 0 {
        push_part(decades, "decade", "decades");
    }
    if years > 0 {
        push_part(years, "year", "years");
    }
    if weeks > 0 {
        push_part(weeks, "week", "weeks");
    }
    if days > 0 {
        push_part(days, "day", "days");
    }
    if hours > 0 {
        push_part(hours, "hour", "hours");
    }
    push_part(minutes, "minute", "minutes");

    format!("up {}\n", parts.join(", ")).into_bytes()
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

    let mut container_mode = sys.env_var(b"PROCPS_CONTAINER").is_some();
    let mut pretty = false;
    let mut raw = false;
    let mut since = false;

    for ev in &parsed.events {
        match *ev {
            OptEvent::Help => {
                let text = help_text(program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Version => {
                let text = format_version(
                    "uptime",
                    &["Joseph Arceneaux", "David MacKenzie", "Kaveh Ghazi"],
                );
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Option { val, .. } => match val {
                x if x == b'h' as i32 => {
                    let text = help_text(program_name);
                    return match write_stdout_checked(sys, program_name, &text, 1) {
                        Ok(()) => 0,
                        Err(code) => code,
                    };
                }
                x if x == b'V' as i32 => {
                    let text = format_version(
                        "uptime",
                        &["Joseph Arceneaux", "David MacKenzie", "Kaveh Ghazi"],
                    );
                    return match write_stdout_checked(sys, program_name, &text, 1) {
                        Ok(()) => 0,
                        Err(code) => code,
                    };
                }
                x if x == b'c' as i32 => container_mode = true,
                x if x == b'p' as i32 => pretty = true,
                x if x == b'r' as i32 => raw = true,
                x if x == b's' as i32 => since = true,
                _ => return 1,
            },
        }
    }

    if parsed.operands.len() > 1 {
        emit_stderr(
            sys,
            &format_extra_operand(program_name, parsed.operands[1], locale),
        );
        return 1;
    }

    let default_utmp = parsed.operands.is_empty();
    let filename = parsed.operands.first().copied().unwrap_or(b"/var/run/utmp");

    let mut status = 0;
    // Canonical GNU Coreutils 9.12 uptime.c calls error(0, errno, "couldn't get boot time")
    // without clearing errno when read_utmp returns 0 entries, leaving EILSEQ (84) in C
    // and EPERM (1) from coreutils.c prctl in non-C locales.
    let mut boot_errno = if locale == LocaleKind::Posix { 84 } else { 1 };
    let mut boot_time: i64 = 0;
    let mut users: usize = 0;

    match sys.read_file(filename) {
        Ok(bytes) => {
            let entries = parse_utmp_records(&bytes);
            for e in &entries {
                if e.ut_type == UTMP_USER_PROCESS
                    && !e.user.is_empty()
                    && (!default_utmp || sys.process_exists(e.pid))
                {
                    users += 1;
                }
                if e.ut_type == UTMP_BOOT_TIME && e.tv_sec > 0 {
                    boot_time = e.tv_sec;
                }
            }
        }
        Err(errno) => {
            boot_errno = errno;
            if !default_utmp && errno != 2 {
                let q = quote_with_style(
                    filename,
                    rustbox_core::quote::QuotingStyle::ShellEscape,
                    locale,
                );
                emit_stderr(sys, &format_error(program_name, Some(errno), &q));
                status = 1;
            }
        }
    }

    let now_opt = sys.clock_realtime_sec().ok();
    let proc_uptime_raw = if default_utmp {
        sys.read_file(b"/proc/uptime").ok()
    } else {
        None
    };
    let container_up_f64 = if container_mode && default_utmp {
        container_uptime_f64(sys)
    } else {
        None
    };

    if default_utmp {
        if let Some(cup) = container_up_f64 {
            if let Some(now) = now_opt {
                boot_time = now.saturating_sub(cup as i64);
            }
        } else if boot_time == 0 {
            if let (Some(now), Some(proc_up)) = (now_opt, &proc_uptime_raw) {
                if let Some(up_secs) = parse_proc_uptime_secs(proc_up) {
                    boot_time = now.saturating_sub(up_secs);
                }
            }
        }
    }

    let resolved_uptime_f64: Option<f64> = if let Some(cup) = container_up_f64 {
        Some(cup)
    } else if let Some(ref proc_up) = proc_uptime_raw {
        parse_proc_uptime_f64(proc_up)
    } else if let Some(now) = now_opt {
        if boot_time != 0 && now >= boot_time {
            Some((now - boot_time) as f64)
        } else {
            None
        }
    } else {
        None
    };

    if raw {
        let Some(now) = now_opt else {
            emit_stderr(sys, &format_error(program_name, Some(boot_errno), b"couldn't get boot time"));
            return 1;
        };
        let Some(up_f64) = resolved_uptime_f64 else {
            emit_stderr(sys, &format_error(program_name, Some(boot_errno), b"couldn't get boot time"));
            return 1;
        };
        let avgs = sys
            .read_file(b"/proc/loadavg")
            .ok()
            .and_then(|b| parse_proc_loadavg(&b))
            .unwrap_or([0, 0, 0]);
        let msg = format!(
            "{now} {up_f64:.6} {users} {}.{:02} {}.{:02} {}.{:02}\n",
            avgs[0] / 100,
            avgs[0] % 100,
            avgs[1] / 100,
            avgs[1] % 100,
            avgs[2] / 100,
            avgs[2] % 100,
        );
        return match write_stdout_checked(sys, program_name, msg.as_bytes(), 1) {
            Ok(()) => 0,
            Err(code) => code,
        };
    }

    if since {
        let up_since = if let Some(cup) = container_up_f64 {
            now_opt.map(|now| now.saturating_sub(cup as i64))
        } else if boot_time != 0 {
            Some(boot_time)
        } else if let (Some(now), Some(up_f64)) = (now_opt, resolved_uptime_f64) {
            Some(now.saturating_sub(up_f64 as i64))
        } else {
            None
        };
        let Some(since_sec) = up_since else {
            emit_stderr(sys, &format_error(program_name, Some(boot_errno), b"couldn't get boot time"));
            return 1;
        };
        let (y, mo, dy, hr, mn, sc) = unix_to_ymd_hms_utc(since_sec);
        let msg = format!("{y:04}-{mo:02}-{dy:02} {hr:02}:{mn:02}:{sc:02}\n");
        return match write_stdout_checked(sys, program_name, msg.as_bytes(), 1) {
            Ok(()) => 0,
            Err(code) => code,
        };
    }

    if pretty {
        let Some(up_f64) = resolved_uptime_f64 else {
            emit_stderr(sys, &format_error(program_name, Some(boot_errno), b"couldn't get boot time"));
            return 1;
        };
        let msg = format_pretty_uptime(up_f64 as i64);
        return match write_stdout_checked(sys, program_name, &msg, 1) {
            Ok(()) => 0,
            Err(code) => code,
        };
    }

    if boot_time == 0 {
        emit_stderr(
            sys,
            &format_error(program_name, Some(boot_errno), b"couldn't get boot time"),
        );
        status = 1;
    }

    let mut out = Vec::new();
    if let Some(now) = now_opt {
        let (h, m, s) = hms_utc(now);
        out.extend_from_slice(format!(" {h:02}:{m:02}:{s:02}  ").as_bytes());
    } else {
        out.extend_from_slice(b" ??:????  ");
        status = 1;
    }

    if let Some(now) = now_opt {
        if boot_time != 0 && now >= boot_time {
            let uptime = now - boot_time;
            let updays = uptime / 86400;
            let uphours = (uptime % 86400) / 3600;
            let upmins = (uptime % 3600) / 60;
            if updays > 0 {
                let unit = if updays == 1 { "day" } else { "days" };
                out.extend_from_slice(
                    format!("up {updays} {unit} {uphours:2}:{upmins:02},  ").as_bytes(),
                );
            } else {
                out.extend_from_slice(format!("up {uphours:2}:{upmins:02},  ").as_bytes());
            }
        } else {
            out.extend_from_slice(b"up ???? days ??:??,  ");
            status = 1;
        }
    } else {
        out.extend_from_slice(b"up ???? days ??:??,  ");
        status = 1;
    }

    let user_unit = if users == 1 { "user" } else { "users" };
    out.extend_from_slice(format!("{users} {user_unit}").as_bytes());

    if let Ok(load_bytes) = sys.read_file(b"/proc/loadavg") {
        if let Some(avgs) = parse_proc_loadavg(&load_bytes) {
            let sep = if decimal_comma(sys) { ',' } else { '.' };
            out.extend_from_slice(
                format!(
                    ",  load average: {}{sep}{:02}, {}{sep}{:02}, {}{sep}{:02}\n",
                    avgs[0] / 100,
                    avgs[0] % 100,
                    avgs[1] / 100,
                    avgs[1] % 100,
                    avgs[2] / 100,
                    avgs[2] % 100
                )
                .as_bytes(),
            );
        } else {
            out.push(b'\n');
        }
    } else {
        out.push(b'\n');
    }

    match write_stdout_checked(sys, program_name, &out, 1) {
        Ok(()) => status,
        Err(code) => code,
    }
}
