// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    days_from_civil, format_ctime_utc, format_ul_version, format_ul_warn, format_ul_warnx,
    parse_ul_u64_or_err, utc_parts_from_unix,
};
use rustbox_sys::{RtcDateTime, Sys};

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

fn emit_out(sys: &mut dyn Sys, prog: &[u8], data: &[u8]) -> i32 {
    match write_stdout_checked(sys, prog, data, 1) {
        Ok(()) => 0,
        Err(rc) => rc,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ClockMode {
    Unset,
    Auto,
    Utc,
    Local,
}

fn format_help(prog: &[u8]) -> Vec<u8> {
    let p = String::from_utf8_lossy(prog);
    format!(
        "\nUsage:\n {p} [options]\n\nEnter a system sleep state until a specified wakeup time.\n\nOptions:\n -a, --auto               reads the clock mode from adjust file (default)\n -A, --adjfile <file>     specifies the path to the adjust file\n                            the default is /etc/adjtime\n     --date <timestamp>   date time of timestamp to wake\n -d, --device <device>    select rtc device (rtc0|rtc1|...)\n -n, --dry-run            does everything, but suspend\n -l, --local              RTC uses local timezone\n     --list-modes         list available modes\n -m, --mode <mode>        standby|mem|... sleep mode\n -s, --seconds <seconds>  seconds to sleep\n -t, --time <time_t>      time to wake\n -u, --utc                RTC uses UTC\n -v, --verbose            verbose messages\n\n -h, --help               display this help\n -V, --version            display version\n\nFor more details see rtcwake(8).\n"
    )
    .into_bytes()
}

fn read_clock_mode_from_adjtime(sys: &dyn Sys, adjfile: &[u8]) -> Option<ClockMode> {
    let data = sys.read_file(adjfile).ok()?;
    let lines: Vec<&[u8]> = data.split(|&b| b == b'\n').collect();
    if lines.len() >= 3 {
        let mode = lines[2].trim_ascii();
        if mode == b"LOCAL" {
            return Some(ClockMode::Local);
        }
        if mode == b"UTC" {
            return Some(ClockMode::Utc);
        }
    }
    None
}

fn rtc_tm_to_unix(tm: &RtcDateTime) -> i64 {
    let days = days_from_civil((tm.year + 1900) as i64, (tm.mon + 1) as u32, tm.mday as u32);
    days * 86400 + (tm.hour as i64) * 3600 + (tm.min as i64) * 60 + (tm.sec as i64)
}

fn unix_to_rtc_tm(sec: i64) -> RtcDateTime {
    let (year, mon, day, hour, min, s, wday) = utc_parts_from_unix(sec);
    RtcDateTime {
        sec: s as i32,
        min: min as i32,
        hour: hour as i32,
        mday: day as i32,
        mon: (mon - 1) as i32,
        year: (year - 1900) as i32,
        wday: wday as i32,
        yday: 0,
        isdst: 0,
    }
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let prog = short_program_name(program_name);
    const OPT_LIST_MODES: i32 = 256;
    let specs = [
        OptSpec { long: "adjfile", short: Some(b'A'), arg_kind: OptArgKind::Required, val: b'A' as i32 },
        OptSpec { long: "auto", short: Some(b'a'), arg_kind: OptArgKind::None, val: b'a' as i32 },
        OptSpec { long: "device", short: Some(b'd'), arg_kind: OptArgKind::Required, val: b'd' as i32 },
        OptSpec { long: "local", short: Some(b'l'), arg_kind: OptArgKind::None, val: b'l' as i32 },
        OptSpec { long: "mode", short: Some(b'm'), arg_kind: OptArgKind::Required, val: b'm' as i32 },
        OptSpec { long: "dry-run", short: Some(b'n'), arg_kind: OptArgKind::None, val: b'n' as i32 },
        OptSpec { long: "seconds", short: Some(b's'), arg_kind: OptArgKind::Required, val: b's' as i32 },
        OptSpec { long: "time", short: Some(b't'), arg_kind: OptArgKind::Required, val: b't' as i32 },
        OptSpec { long: "utc", short: Some(b'u'), arg_kind: OptArgKind::None, val: b'u' as i32 },
        OptSpec { long: "verbose", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'v' as i32 },
        OptSpec { long: "list-modes", short: None, arg_kind: OptArgKind::None, val: OPT_LIST_MODES },
        OptSpec { long: "help", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
        OptSpec { long: "version", short: Some(b'V'), arg_kind: OptArgKind::None, val: b'V' as i32 },
    ];

    let parsed = match parse_getopt_long(
        prog,
        args,
        &specs,
        GetoptMode::Permute,
        is_posixly_correct(sys),
        current_locale(sys),
    ) {
        Ok(p) => p,
        Err(e) => {
            emit_stderr(sys, &e.stderr);
            return 1;
        }
    };

    if !parsed.operands.is_empty() {
        emit_stderr(sys, &format_ul_warnx(prog, b"unexpected number of arguments"));
        return 1;
    }

    let mut adjfile: &[u8] = b"/etc/adjtime";
    let mut clock_mode = ClockMode::Auto;
    let mut device: &[u8] = b"rtc0";
    let mut sleep_mode: &[u8] = b"standby";
    let mut dry_run = false;
    let mut seconds: Option<u64> = None;
    let mut alarm_time: Option<i64> = None;
    let mut verbose = false;
    let mut list_modes = false;

    for ev in parsed.events {
        match ev {
            OptEvent::Help => return emit_out(sys, prog, &format_help(prog)),
            OptEvent::Version => return emit_out(sys, prog, &format_ul_version(prog)),
            OptEvent::Option { val, arg } => match val {
                x if x == b'A' as i32 => {
                    if let Some(v) = arg {
                        adjfile = v;
                    }
                }
                x if x == b'a' as i32 => clock_mode = ClockMode::Auto,
                x if x == b'd' as i32 => {
                    if let Some(v) = arg {
                        device = v;
                    }
                }
                x if x == b'l' as i32 => clock_mode = ClockMode::Local,
                x if x == b'm' as i32 => {
                    if let Some(v) = arg {
                        if !matches!(
                            v,
                            b"standby"
                                | b"mem"
                                | b"freeze"
                                | b"disk"
                                | b"off"
                                | b"no"
                                | b"on"
                                | b"disable"
                                | b"show"
                        ) {
                            let m = format!(
                                "unrecognized suspend state '{}'",
                                String::from_utf8_lossy(v)
                            );
                            emit_stderr(sys, &format_ul_warnx(prog, m.as_bytes()));
                            return 1;
                        }
                        sleep_mode = v;
                    }
                }
                x if x == b'n' as i32 => dry_run = true,
                x if x == b's' as i32 => {
                    if let Some(v) = arg {
                        match parse_ul_u64_or_err(prog, v, b"failed to parse seconds") {
                            Ok(s) => seconds = Some(s),
                            Err(e) => {
                                emit_stderr(sys, &e);
                                return 1;
                            }
                        }
                    }
                }
                x if x == b't' as i32 => {
                    if let Some(v) = arg {
                        match parse_ul_u64_or_err(prog, v, b"failed to parse time_t") {
                            Ok(t) => alarm_time = Some(t as i64),
                            Err(e) => {
                                emit_stderr(sys, &e);
                                return 1;
                            }
                        }
                    }
                }
                x if x == b'u' as i32 => clock_mode = ClockMode::Utc,
                x if x == b'v' as i32 => verbose = true,
                OPT_LIST_MODES => list_modes = true,
                x if x == b'h' as i32 => return emit_out(sys, prog, &format_help(prog)),
                x if x == b'V' as i32 => return emit_out(sys, prog, &format_ul_version(prog)),
                _ => {}
            },
        }
    }

    if list_modes {
        return emit_out(sys, prog, b"standby mem freeze disk off no on disable show\n");
    }

    if clock_mode == ClockMode::Auto || clock_mode == ClockMode::Unset {
        if let Some(m) = read_clock_mode_from_adjtime(sys, adjfile) {
            clock_mode = m;
        } else {
            let msg = format!(
                "{}: assuming RTC uses UTC ...\n",
                String::from_utf8_lossy(prog)
            );
            let _ = emit_out(sys, prog, msg.as_bytes());
            clock_mode = ClockMode::Utc;
        }
    }

    let need_alarm = !matches!(sleep_mode, b"show" | b"disable");
    if need_alarm && seconds.is_none() && alarm_time.is_none() {
        emit_stderr(
            sys,
            &format_ul_warnx(prog, b"must provide wake time (see --seconds, --time and --date options)"),
        );
        return 1;
    }

    let dev_path: Vec<u8> = if device.starts_with(b"/dev") {
        device.to_vec()
    } else {
        let mut p = b"/dev/".to_vec();
        p.extend_from_slice(device);
        p
    };

    let fd = if matches!(sleep_mode, b"show") {
        sys.open_file_read(&dev_path)
    } else {
        sys.open_file_rdwr(&dev_path)
    };
    let fd = match fd {
        Ok(f) => f,
        Err(e) => {
            let m = format!("{}: unable to find device", String::from_utf8_lossy(&dev_path));
            emit_stderr(sys, &format_ul_warn(prog, m.as_bytes(), e));
            return 1;
        }
    };

    if !matches!(sleep_mode, b"on" | b"no") {
        let dev_short = device.strip_prefix(b"/dev/").unwrap_or(device);
        let wakeup_path = format!(
            "/sys/class/rtc/{}/device/power/wakeup",
            String::from_utf8_lossy(dev_short)
        );
        let enabled = match sys.read_file(wakeup_path.as_bytes()) {
            Ok(bytes) => bytes.trim_ascii() == b"enabled",
            Err(e) => {
                let m = format!("cannot open {}", wakeup_path);
                emit_stderr(sys, &format_ul_warn(prog, m.as_bytes(), e));
                false
            }
        };
        if !enabled {
            let _ = sys.close_fd(fd);
            let m = format!(
                "{} not enabled for wakeup events",
                String::from_utf8_lossy(device)
            );
            emit_stderr(sys, &format_ul_warnx(prog, m.as_bytes()));
            return 1;
        }
    }

    let rc = if sleep_mode == b"show" {
        match sys.rtc_wkalm_rd(fd) {
            Ok(alm) => {
                if alm.enabled != 0 {
                    let ts = rtc_tm_to_unix(&alm.time);
                    let line = format!("alarm: on  {}\n", String::from_utf8_lossy(&format_ctime_utc(ts)));
                    emit_out(sys, prog, line.as_bytes())
                } else {
                    emit_out(sys, prog, b"alarm: off\n")
                }
            }
            Err(e) => {
                emit_stderr(sys, &format_ul_warn(prog, b"read rtc alarm failed", e));
                1
            }
        }
    } else if sleep_mode == b"disable" {
        let zero = RtcDateTime::default();
        if let Err(e) = sys.rtc_wkalm_set(fd, false, &zero) {
            if let Err(e2) = sys.rtc_alarm_set(fd, &zero, false) {
                emit_stderr(sys, &format_ul_warn(prog, b"disable rtc alarm failed", e2.max(e)));
                1
            } else {
                0
            }
        } else {
            0
        }
    } else {
        let rtc_tm = match sys.rtc_read_time(fd) {
            Ok(t) => t,
            Err(e) => {
                let _ = sys.close_fd(fd);
                emit_stderr(sys, &format_ul_warn(prog, b"read rtc time failed", e));
                return 1;
            }
        };
        let rtc_now = rtc_tm_to_unix(&rtc_tm);
        let wake_sec = if let Some(s) = seconds {
            rtc_now + s as i64
        } else {
            alarm_time.unwrap_or(rtc_now)
        };
        let wake_tm = unix_to_rtc_tm(wake_sec);
        let tz_tag = if clock_mode == ClockMode::Local { "local" } else { "UTC" };
        let msg = format!(
            "{}: wakeup from \"{}\" using {} at {}\n",
            String::from_utf8_lossy(prog),
            String::from_utf8_lossy(sleep_mode),
            String::from_utf8_lossy(&dev_path),
            String::from_utf8_lossy(&format_ctime_utc(wake_sec)),
        );
        if verbose {
            let vmsg = format!(
                "Using {} time.\n",
                tz_tag
            );
            let _ = emit_out(sys, prog, vmsg.as_bytes());
        }
        if !dry_run {
            if let Err(e) = sys.rtc_wkalm_set(fd, true, &wake_tm) {
                if let Err(e2) = sys.rtc_alarm_set(fd, &wake_tm, true) {
                    let _ = sys.close_fd(fd);
                    emit_stderr(sys, &format_ul_warn(prog, b"set rtc alarm failed", e2.max(e)));
                    return 1;
                }
            }
        }
        let _ = emit_out(sys, prog, msg.as_bytes());
        let disarm_alarm = |sys: &mut dyn Sys, rtc_fd: i32| {
            let zero = RtcDateTime::default();
            if sys.rtc_wkalm_set(rtc_fd, false, &zero).is_err() {
                let _ = sys.rtc_alarm_set(rtc_fd, &zero, false);
            }
        };
        if !dry_run {
            match sleep_mode {
                b"standby" | b"mem" | b"freeze" | b"disk" => {
                    let pfd = match sys.open_wr_only_existing(b"/sys/power/state") {
                        Ok(p) => p,
                        Err(e) => {
                            disarm_alarm(sys, fd);
                            emit_stderr(sys, &format_ul_warn(prog, b"cannot open /sys/power/state", e));
                            let _ = sys.close_fd(fd);
                            return 1;
                        }
                    };
                    let mut state_line = sleep_mode.to_vec();
                    state_line.push(b'\n');
                    let wr = sys.write_fd(pfd, &state_line);
                    let cl = sys.close_fd(pfd);
                    if let Err(e) = wr.and(cl) {
                        disarm_alarm(sys, fd);
                        emit_stderr(sys, &format_ul_warn(prog, b"write /sys/power/state failed", e));
                        let _ = sys.close_fd(fd);
                        return 1;
                    }
                    disarm_alarm(sys, fd);
                }
                b"off" => {
                    let pwr = sys.execvp(b"/sbin/poweroff", &[b"/sbin/poweroff"]);
                    // If execvp returned, try kernel poweroff syscall before failing closed.
                    const LINUX_REBOOT_CMD_POWER_OFF: u32 = 0x4321_fedc;
                    if let Err(e) = sys.reboot_action(LINUX_REBOOT_CMD_POWER_OFF) {
                        disarm_alarm(sys, fd);
                        emit_stderr(
                            sys,
                            &format_ul_warn(
                                prog,
                                b"failed to power off system",
                                if e != 0 { e } else { pwr },
                            ),
                        );
                        let _ = sys.close_fd(fd);
                        return 1;
                    }
                }
                b"on" => {
                    let mut irq_buf = [0u8; 8];
                    loop {
                        match sys.read_fd(fd, &mut irq_buf) {
                            Ok(n) if n > 0 => break,
                            Ok(_) => {
                                disarm_alarm(sys, fd);
                                emit_stderr(sys, &format_ul_warnx(prog, b"rtc read EOF before alarm"));
                                let _ = sys.close_fd(fd);
                                return 1;
                            }
                            Err(4) => continue,
                            Err(e) => {
                                disarm_alarm(sys, fd);
                                emit_stderr(sys, &format_ul_warn(prog, b"rtc read failed", e));
                                let _ = sys.close_fd(fd);
                                return 1;
                            }
                        }
                    }
                    disarm_alarm(sys, fd);
                }
                b"no" => {}
                _ => {
                    disarm_alarm(sys, fd);
                    emit_stderr(sys, &format_ul_warnx(prog, b"unsupported suspend mode"));
                    let _ = sys.close_fd(fd);
                    return 1;
                }
            }
        }
        0
    };

    let _ = sys.close_fd(fd);
    rc
}
