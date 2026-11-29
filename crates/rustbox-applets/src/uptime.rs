// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info, format_error,
    format_extra_operand, format_version,
};
use rustbox_core::getopt::{OptEvent, parse_standard_options_only};
use rustbox_core::locale::LocaleKind;
use rustbox_core::quote::quote_with_style;
use rustbox_core::utmp::{
    UTMP_BOOT_TIME, UTMP_USER_PROCESS, hms_utc, parse_proc_loadavg, parse_proc_uptime_secs,
    parse_utmp_records,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, write_stdout_checked};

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

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
    let parsed = match parse_standard_options_only(program_name, args, locale) {
        Ok(p) => p,
        Err(err) => {
            emit_stderr(sys, &err.stderr);
            return 1;
        }
    };
    for ev in &parsed.events {
        match ev {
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
            _ => {}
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
    if default_utmp && boot_time == 0 {
        if let (Some(now), Ok(proc_up)) = (now_opt, sys.read_file(b"/proc/uptime")) {
            if let Some(up_secs) = parse_proc_uptime_secs(&proc_up) {
                boot_time = now.saturating_sub(up_secs);
            }
        }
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
