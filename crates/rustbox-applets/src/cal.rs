// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    cal_center_lead, cal_center_trail, format_ul_version, format_ul_warnx, parse_ul_s32_or_err,
    utc_parts_from_unix,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const SPECS: [OptSpec<'static>; 17] = [
    OptSpec { long: "one", short: Some(b'1'), arg_kind: OptArgKind::None, val: b'1' as i32 },
    OptSpec { long: "three", short: Some(b'3'), arg_kind: OptArgKind::None, val: b'3' as i32 },
    OptSpec { long: "months", short: Some(b'n'), arg_kind: OptArgKind::Required, val: b'n' as i32 },
    OptSpec { long: "span", short: Some(b'S'), arg_kind: OptArgKind::None, val: b'S' as i32 },
    OptSpec { long: "sunday", short: Some(b's'), arg_kind: OptArgKind::None, val: b's' as i32 },
    OptSpec { long: "monday", short: Some(b'm'), arg_kind: OptArgKind::None, val: b'm' as i32 },
    OptSpec { long: "julian", short: Some(b'j'), arg_kind: OptArgKind::None, val: b'j' as i32 },
    OptSpec { long: "reform", short: None, arg_kind: OptArgKind::Required, val: 256 },
    OptSpec { long: "iso", short: None, arg_kind: OptArgKind::None, val: 257 },
    OptSpec { long: "year", short: Some(b'y'), arg_kind: OptArgKind::None, val: b'y' as i32 },
    OptSpec { long: "twelve", short: Some(b'Y'), arg_kind: OptArgKind::None, val: b'Y' as i32 },
    OptSpec { long: "week", short: Some(b'w'), arg_kind: OptArgKind::Optional, val: b'w' as i32 },
    OptSpec { long: "vertical", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'v' as i32 },
    OptSpec { long: "columns", short: Some(b'c'), arg_kind: OptArgKind::Required, val: b'c' as i32 },
    OptSpec { long: "color", short: None, arg_kind: OptArgKind::Optional, val: 258 },
    OptSpec { long: "help", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
    OptSpec { long: "version", short: Some(b'V'), arg_kind: OptArgKind::None, val: b'V' as i32 },
];

const MONTHS_FULL: [&str; 12] = [
    "January", "February", "March", "April", "May", "June",
    "July", "August", "September", "October", "November", "December",
];

const WEEKDAYS_SU0: [&str; 7] = ["Su", "Mo", "Tu", "We", "Th", "Fr", "Sa"];
const WEEKDAYS_JUL_SU0: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];

const DAYS_IN_MONTH: [[i32; 13]; 2] = [
    [0, 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31],
    [0, 31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31],
];

const REFORMATION_MONTH: i32 = 9;
const NUMBER_MISSING_DAYS: i32 = 11;
const YDAY_AFTER_MISSING: i32 = 258;
const NONEDAY: i32 = 7;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Reform {
    Y1752,
    Gregorian,
    Julian,
}

impl Reform {
    fn reform_year(self) -> i32 {
        match self {
            Reform::Y1752 => 1752,
            Reform::Gregorian => i32::MIN,
            Reform::Julian => i32::MAX,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ColorMode {
    Undef,
    Auto,
    Never,
    Always,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ColumnsOpt {
    MaxThree,
    Auto,
    Fixed(usize),
}

struct CalColors {
    today: String,
    weeknumber: String,
    weeks: String,
    header: String,
    workday: String,
    weekend: String,
}

impl CalColors {
    fn empty() -> Self {
        CalColors {
            today: String::new(),
            weeknumber: String::new(),
            weeks: String::new(),
            header: String::new(),
            workday: String::new(),
            weekend: String::new(),
        }
    }

    fn defaults() -> Self {
        CalColors {
            today: String::from("\x1b[7m"),
            weeknumber: String::from("\x1b[7m"),
            weeks: String::new(),
            header: String::new(),
            workday: String::new(),
            weekend: String::new(),
        }
    }
}

fn color_from_name(name: &str) -> Option<&'static str> {
    match name {
        "black" => Some("\x1b[30m"),
        "blink" => Some("\x1b[5m"),
        "blue" => Some("\x1b[34m"),
        "bold" => Some("\x1b[1m"),
        "brown" => Some("\x1b[33m"),
        "cyan" => Some("\x1b[36m"),
        "darkgray" => Some("\x1b[1;30m"),
        "gray" | "lightgray" => Some("\x1b[37m"),
        "green" => Some("\x1b[32m"),
        "halfbright" => Some("\x1b[2m"),
        "lightblue" => Some("\x1b[1;34m"),
        "lightcyan" => Some("\x1b[1;36m"),
        "lightgreen" => Some("\x1b[1;32m"),
        "lightmagenta" => Some("\x1b[1;35m"),
        "lightred" => Some("\x1b[1;31m"),
        "magenta" => Some("\x1b[35m"),
        "red" => Some("\x1b[31m"),
        "reset" => Some("\x1b[0m"),
        "reverse" => Some("\x1b[7m"),
        "white" => Some("\x1b[1;37m"),
        "yellow" => Some("\x1b[1;33m"),
        _ => None,
    }
}

fn canonicalize_color_seq(raw: &str) -> Option<String> {
    if raw.is_empty() {
        return None;
    }
    let first = raw.as_bytes()[0];
    if first != b'\\' && !raw.contains(';') && first.is_ascii_alphabetic() {
        return color_from_name(raw).map(String::from);
    }
    let mut out = String::from("\x1b[");
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            match bytes[i + 1] {
                b'a' => out.push('\x07'),
                b'b' => out.push('\x08'),
                b'e' => out.push('\x1b'),
                b'f' => out.push('\x0c'),
                b'n' => out.push('\n'),
                b'r' => out.push('\r'),
                b't' => out.push('\t'),
                b'v' => out.push('\x0b'),
                b'\\' => out.push('\\'),
                b'_' => out.push(' '),
                b'#' => out.push('#'),
                b'?' => out.push('?'),
                other => {
                    out.push('\\');
                    out.push(other as char);
                }
            }
            i += 2;
        } else {
            out.push(bytes[i] as char);
            i += 1;
        }
    }
    out.push('m');
    Some(out)
}

fn classify_color_filename(name: &str, utilname: &str, termname: Option<&str>) -> Option<(u8, u32)> {
    if name.is_empty() || name.starts_with('.') {
        return None;
    }
    let dot = name.rfind('.')?;
    let ftype = &name[dot + 1..];
    let kind = match ftype {
        "disable" => 0,
        "enable" => 1,
        "scheme" => 2,
        _ => return None,
    };
    let prefix = &name[..dot];
    let mut score = 1u32;
    if prefix.is_empty() {
        return Some((kind, score));
    }
    if let Some(at) = prefix.find('@') {
        let tk_util = &prefix[..at];
        let tk_term = &prefix[at + 1..];
        if !tk_util.is_empty() {
            if tk_util != utilname {
                return None;
            }
            score += 20;
        }
        if termname != Some(tk_term) {
            return None;
        }
        score += 10;
    } else {
        if prefix != utilname {
            return None;
        }
        score += 20;
    }
    Some((kind, score))
}

fn load_cal_colors(mode: ColorMode, sys: &dyn Sys) -> (bool, CalColors) {
    let is_tty = sys.is_tty(1);
    let term_bytes = sys.env_var(b"TERM");
    let term = term_bytes.as_deref().and_then(|b| core::str::from_utf8(b).ok());
    let ready = is_tty && term.is_some();

    let mut dirs: Vec<Vec<u8>> = Vec::new();
    if let Some(xdg) = sys.env_var(b"XDG_CONFIG_HOME") {
        let mut p = xdg;
        p.extend_from_slice(b"/terminal-colors.d");
        dirs.push(p);
    } else if let Some(home) = sys.env_var(b"HOME") {
        let mut p = home;
        p.extend_from_slice(b"/.config/terminal-colors.d");
        dirs.push(p);
    }
    dirs.push(b"/etc/terminal-colors.d".to_vec());

    let mut disable_score = 0u32;
    let mut enable_score = 0u32;
    let mut scheme_score = 0u32;
    let mut scheme_path: Option<Vec<u8>> = None;

    if mode == ColorMode::Always || (mode == ColorMode::Undef && sys.env_var(b"NO_COLOR").is_none() && ready) || (mode == ColorMode::Auto && ready) {
        for dir in &dirs {
            let Ok(entries) = sys.read_dir(dir) else {
                continue;
            };
            for (ent, _) in entries {
                let Ok(fname) = core::str::from_utf8(&ent) else {
                    continue;
                };
                if let Some((kind, score)) = classify_color_filename(fname, "cal", term) {
                    match kind {
                        0 if score > disable_score => disable_score = score,
                        1 if score > enable_score => enable_score = score,
                        2 if score > scheme_score => {
                            scheme_score = score;
                            let mut full = dir.clone();
                            full.push(b'/');
                            full.extend_from_slice(&ent);
                            scheme_path = Some(full);
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    let enabled = match mode {
        ColorMode::Always => true,
        ColorMode::Never => false,
        ColorMode::Auto => ready,
        ColorMode::Undef => ready && sys.env_var(b"NO_COLOR").is_none() && disable_score <= enable_score,
    };

    if !enabled {
        return (false, CalColors::empty());
    }

    let mut colors = CalColors::defaults();
    if let Some(spath) = scheme_path {
        if let Ok(raw) = sys.read_file(&spath) {
            if let Ok(txt) = core::str::from_utf8(&raw) {
                for line in txt.lines() {
                    let trimmed = line.trim();
                    if trimmed.is_empty() || trimmed.starts_with('#') {
                        continue;
                    }
                    let mut parts = trimmed.split_ascii_whitespace();
                    let Some(k) = parts.next() else { continue };
                    let Some(v) = parts.next() else { continue };
                    if let Some(seq) = canonicalize_color_seq(v) {
                        match k {
                            "today" => colors.today = seq,
                            "weeknumber" => colors.weeknumber = seq,
                            "weeks" => colors.weeks = seq,
                            "header" => colors.header = seq,
                            "workday" => colors.workday = seq,
                            "weekend" => colors.weekend = seq,
                            _ => {}
                        }
                    }
                }
            }
        }
    }
    (true, colors)
}

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let prog = core::str::from_utf8(short_program_name(program_name)).unwrap_or("cal");
    format!(
        "\nUsage:\n {prog} [options] [[[day] month] year]\n {prog} [options] <timestamp|monthname>\n\n\
         Display a calendar, or some part of it.\n\
         Without any arguments, display the current month.\n\n\
         Options:\n \
         -1, --one             show only a single month (default)\n \
         -3, --three           show three months spanning the date\n \
         -n, --months <num>    show num months starting with date's month\n \
         -S, --span            span the date when displaying multiple months\n \
         -s, --sunday          Sunday as first day of week\n \
         -m, --monday          Monday as first day of week\n \
         -j, --julian          use day-of-year for all calendars\n     \
             --reform <val>    Gregorian reform date (1752|gregorian|iso|julian)\n     \
             --iso             alias for --reform=iso\n \
         -y, --year            show the whole year\n \
         -Y, --twelve          show the next twelve months\n \
         -w, --week[=<num>]    show US or ISO-8601 week numbers\n \
         -v, --vertical        show day vertically instead of line\n \
         -c, --columns <width> amount of columns to use\n     \
             --color[=<when>]  colorize messages (auto, always or never)\n                         \
                               colors are enabled by default\n\n \
         -h, --help            display this help\n \
         -V, --version         display version\n\n\
         For more details see cal(1).\n",
        prog = prog
    )
    .into_bytes()
}

fn is_leap_year(year: i32, reform: Reform) -> bool {
    if year <= reform.reform_year() {
        year % 4 == 0
    } else {
        (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
    }
}

fn day_in_year(day: i32, month: i32, year: i32, reform: Reform) -> i32 {
    let leap = usize::from(is_leap_year(year, reform));
    let mut total = day;
    for m in 1..month {
        total += DAYS_IN_MONTH[leap][m as usize];
    }
    total
}

fn day_in_week(day: i32, month: i32, mut year: i32, reform: Reform) -> i32 {
    const REFORM_TBL: [i32; 12] = [0, 3, 2, 5, 0, 3, 5, 1, 4, 6, 2, 4];
    const OLD_TBL: [i32; 12] = [5, 1, 0, 3, 5, 1, 3, 6, 2, 4, 0, 2];

    let reform_year = reform.reform_year();
    let m_idx = if month > 0 && (month as usize - 1) < OLD_TBL.len() {
        (month - 1) as usize
    } else {
        OLD_TBL.len() - 1
    };

    if year != reform_year.saturating_add(1) {
        year -= i32::from(month < 3);
    } else {
        year -= i32::from(month < 3) + 14;
    }

    let y = year as i64;
    if reform_year < year
        || (year == reform_year && REFORMATION_MONTH < month)
        || (year == reform_year && month == REFORMATION_MONTH && 13 < day)
    {
        ((y + y / 4 - y / 100 + y / 400 + REFORM_TBL[m_idx] as i64 + day as i64) % 7) as i32
    } else if year < reform_year
        || (year == reform_year && month < REFORMATION_MONTH)
        || (year == reform_year && month == REFORMATION_MONTH && day < 3)
    {
        ((y + y / 4 + OLD_TBL[m_idx] as i64 + day as i64) % 7) as i32
    } else {
        NONEDAY
    }
}

fn week_number(day: i32, mut month: i32, year: i32, reform: Reform, iso_mode: bool) -> i32 {
    let wday = day_in_week(1, 1, year, reform);
    let mut fday = if iso_mode {
        wday + if wday >= 5 { -2 } else { 5 }
    } else {
        wday + 6
    };
    if day > 31 {
        month = 1;
    }
    let yday = day_in_year(day, month, year, reform);
    if year == reform.reform_year() && yday >= YDAY_AFTER_MISSING {
        fday -= NUMBER_MISSING_DAYS;
    }
    if yday + fday < 7 {
        return week_number(31, 12, year - 1, reform, iso_mode);
    }
    if iso_mode
        && yday >= 363
        && (1..=3).contains(&day_in_week(day, month, year, reform))
        && (1..=3).contains(&day_in_week(31, 12, year, reform))
    {
        return week_number(1, 1, year + 1, reform, iso_mode);
    }
    (yday + fday) / 7
}

fn week_to_day(req_week: i32, req_year: i32, reform: Reform, iso_mode: bool) -> i32 {
    let wday = day_in_week(1, 1, req_year, reform);
    let mut yday = req_week * 7 - wday;
    if req_year == reform.reform_year() && yday >= YDAY_AFTER_MISSING {
        yday += NUMBER_MISSING_DAYS;
    }
    if iso_mode {
        yday -= if wday >= 5 { -2 } else { 5 };
    } else {
        yday -= 6;
    }
    if yday <= 0 { 1 } else { yday }
}

fn center_into(out: &mut String, text: &str, width: usize) {
    let len = text.len().min(width);
    let lead = cal_center_lead(width as u32, len as u32) as usize;
    let trail = cal_center_trail(width as u32, len as u32) as usize;
    for _ in 0..lead {
        out.push(' ');
    }
    out.push_str(&text[..len]);
    for _ in 0..trail {
        out.push(' ');
    }
}

fn left_into(out: &mut String, text: &str, width: usize) {
    let len = text.len().min(width);
    out.push_str(&text[..len]);
    for _ in len..width {
        out.push(' ');
    }
}

fn push_colored(out: &mut String, seq: &str, body: &str) {
    if !seq.is_empty() {
        out.push_str(seq);
        out.push_str(body);
        out.push_str("\x1b[0m");
    } else {
        out.push_str(body);
    }
}

fn push_seq_start(out: &mut String, seq: &str) {
    if !seq.is_empty() {
        out.push_str(seq);
    }
}

fn push_seq_end(out: &mut String, seq: &str) {
    if !seq.is_empty() {
        out.push_str("\x1b[0m");
    }
}

struct CalMonthData {
    year: i32,
    month: i32,
    days: [i32; 42],   // -1 for SPACE
    weeks: [i32; 6],   // -1 for SPACE
}

fn fill_month(
    year: i32,
    month: i32,
    julian: bool,
    monday_first: bool,
    show_weeks: bool,
    reform: Reform,
) -> CalMonthData {
    let weekstart = if monday_first { 1 } else { 0 };
    let mut first_week_day = day_in_week(1, month, year, reform);
    let mut j = if julian { day_in_year(1, month, year, reform) } else { 1 };
    let mut month_days = j + DAYS_IN_MONTH[usize::from(is_leap_year(year, reform))][month as usize];

    if weekstart != 0 {
        first_week_day -= weekstart;
        if first_week_day < 0 {
            first_week_day = 7 - weekstart;
        }
        month_days += weekstart - 1;
    }

    let mut days = [-1i32; 42];
    let mut weeklines_empty = 0i32;
    let reform_year = reform.reform_year();

    for cell in &mut days {
        if first_week_day > 0 {
            *cell = -1;
            first_week_day -= 1;
            continue;
        }
        if j < month_days {
            if year == reform_year && month == REFORMATION_MONTH && (j == 3 || j == 247) {
                j += NUMBER_MISSING_DAYS;
            }
            *cell = j;
            j += 1;
            continue;
        }
        *cell = -1;
        weeklines_empty += 1;
    }

    let mut weeks = [-1i32; 6];
    if show_weeks {
        let mut weeknum = week_number(1, month, year, reform, monday_first);
        let mut weeklines = 6 - weeklines_empty / 7;
        for (i, wslot) in weeks.iter_mut().enumerate() {
            if weeklines > 0 {
                if weeknum > 52 {
                    weeknum = week_number(days[i * 7], month, year, reform, monday_first);
                }
                *wslot = weeknum;
                weeknum += 1;
            } else {
                *wslot = -1;
            }
            weeklines -= 1;
        }
    }

    CalMonthData { year, month, days, weeks }
}

fn parse_month_name(tok: &[u8]) -> Option<i32> {
    if tok.len() < 3 {
        return None;
    }
    let low: Vec<u8> = tok.iter().map(|b| b.to_ascii_lowercase()).collect();
    for (idx, name) in MONTHS_FULL.iter().enumerate() {
        let nl = name.to_ascii_lowercase();
        if nl.as_bytes().starts_with(&low) {
            return Some((idx + 1) as i32);
        }
    }
    None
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

    let mut num_months: Option<i32> = None;
    let mut span_months = false;
    let mut monday_first = false;
    let mut julian = false;
    let mut reform = Reform::Y1752;
    let mut yflag = false;
    let mut big_yflag = false;
    let mut show_weeks = false;
    let mut req_week = 0i32;
    let mut vertical = false;
    let mut cols_opt = ColumnsOpt::MaxThree;
    let mut colormode = ColorMode::Undef;

    for ev in &parsed.events {
        match *ev {
            OptEvent::Help | OptEvent::Option { val: 104, .. } => {
                let help = help_text(program_name);
                return match write_stdout_checked(sys, program_name, &help, 1) {
                    Ok(()) => 0,
                    Err(c) => c,
                };
            }
            OptEvent::Version | OptEvent::Option { val: 86, .. } => {
                let ver = format_ul_version(program_name);
                return match write_stdout_checked(sys, program_name, &ver, 1) {
                    Ok(()) => 0,
                    Err(c) => c,
                };
            }
            OptEvent::Option { val: 49, .. } => num_months = Some(1),
            OptEvent::Option { val: 51, .. } => {
                num_months = Some(3);
                span_months = true;
            }
            OptEvent::Option { val: 110, arg: Some(a) } => {
                if big_yflag || yflag {
                    emit_stderr(
                        sys,
                        &format_ul_warnx(program_name, b"options -Y, -y, and -n are mutually exclusive"),
                    );
                    return 1;
                }
                match parse_ul_s32_or_err(program_name, a, b"invalid month argument") {
                    Ok(v) if v >= 1 => num_months = Some(v),
                    Ok(_) => {
                        emit_stderr(sys, b"cal: illegal months value\n");
                        return 1;
                    }
                    Err(e) => {
                        emit_stderr(sys, &e);
                        return 1;
                    }
                }
            }
            OptEvent::Option { val: 83, .. } => span_months = true,
            OptEvent::Option { val: 115, .. } => monday_first = false,
            OptEvent::Option { val: 109, .. } => monday_first = true,
            OptEvent::Option { val: 106, .. } => julian = true,
            OptEvent::Option { val: 256, arg: Some(a) } => {
                reform = match a {
                    b"1752" => Reform::Y1752,
                    b"gregorian" | b"iso" => Reform::Gregorian,
                    b"julian" => Reform::Julian,
                    _ => {
                        let s = core::str::from_utf8(a).unwrap_or("");
                        emit_stderr(
                            sys,
                            &format_ul_warnx(program_name, format!("invalid --reform value: '{s}'").as_bytes()),
                        );
                        return 1;
                    }
                };
            }
            OptEvent::Option { val: 257, .. } => reform = Reform::Gregorian,
            OptEvent::Option { val: 121, .. } => {
                if big_yflag || num_months.is_some() {
                    emit_stderr(
                        sys,
                        &format_ul_warnx(program_name, b"options -Y, -y, and -n are mutually exclusive"),
                    );
                    return 1;
                }
                yflag = true;
            }
            OptEvent::Option { val: 89, .. } => {
                if yflag || num_months.is_some() {
                    emit_stderr(
                        sys,
                        &format_ul_warnx(program_name, b"options -Y, -y, and -n are mutually exclusive"),
                    );
                    return 1;
                }
                big_yflag = true;
            }
            OptEvent::Option { val: 119, arg } => {
                if let Some(a) = arg {
                    let s = a.strip_prefix(b"=").unwrap_or(a);
                    match parse_ul_s32_or_err(program_name, s, b"invalid week argument") {
                        Ok(w) if (1..=54).contains(&w) => req_week = w,
                        Ok(_) => {
                            emit_stderr(sys, &format_ul_warnx(program_name, b"illegal week value: use 1-54"));
                            return 1;
                        }
                        Err(e) => {
                            emit_stderr(sys, &e);
                            return 1;
                        }
                    }
                }
                show_weeks = true;
            }
            OptEvent::Option { val: 118, .. } => vertical = true,
            OptEvent::Option { val: 99, arg: Some(a) } => {
                if a == b"auto" {
                    cols_opt = ColumnsOpt::Auto;
                } else {
                    match parse_ul_s32_or_err(program_name, a, b"failed to parse columns") {
                        Ok(v) if v >= 1 => cols_opt = ColumnsOpt::Fixed(v as usize),
                        Ok(_) => {
                            emit_stderr(sys, &format_ul_warnx(program_name, b"failed to parse columns"));
                            return 1;
                        }
                        Err(e) => {
                            emit_stderr(sys, &e);
                            return 1;
                        }
                    }
                }
            }
            OptEvent::Option { val: 258, arg } => {
                colormode = match arg {
                    None => ColorMode::Auto,
                    Some(a) => {
                        let s = a.strip_prefix(b"=").unwrap_or(a);
                        if s.eq_ignore_ascii_case(b"auto") {
                            ColorMode::Auto
                        } else if s.eq_ignore_ascii_case(b"always") {
                            ColorMode::Always
                        } else if s.eq_ignore_ascii_case(b"never") {
                            ColorMode::Never
                        } else {
                            let ms = core::str::from_utf8(s).unwrap_or("");
                            emit_stderr(
                                sys,
                                &format_ul_warnx(program_name, format!("unsupported color mode: {ms}").as_bytes()),
                            );
                            return 1;
                        }
                    }
                };
            }
            _ => {}
        }
    }

    let now_sec = sys
        .env_var(b"CAL_TEST_TIME")
        .and_then(|v| core::str::from_utf8(&v).ok().and_then(|s| s.trim().parse::<i64>().ok()))
        .unwrap_or_else(|| sys.clock_realtime_sec().unwrap_or(0));
    let (now_year_i64, now_mon_u32, now_day_u32, _, _, _, _) = utc_parts_from_unix(now_sec);
    let now_year = now_year_i64 as i32;
    let now_mon = now_mon_u32 as i32;
    let now_day = now_day_u32 as i32;

    let mut year = now_year;
    let mut month = 0i32;
    let mut req_day = 0i32;
    let mut operands = parsed.operands.as_slice();

    if operands.len() == 1 && (operands[0].is_empty() || !operands[0].iter().all(|b| b.is_ascii_digit())) {
        if let Some(m) = parse_month_name(operands[0]) {
            month = m;
            operands = &[];
        } else {
            let s = core::str::from_utf8(operands[0]).unwrap_or("");
            emit_stderr(
                sys,
                &format_ul_warnx(
                    program_name,
                    format!("failed to parse timestamp or unknown month name: {s}").as_bytes(),
                ),
            );
            return 1;
        }
    }

    match operands {
        [] => {
            if req_week == 0 {
                req_day = day_in_year(now_day, now_mon, now_year, reform);
                if month == 0 {
                    month = now_mon;
                }
            }
        }
        [op1] => {
            year = match parse_ul_s32_or_err(program_name, op1, b"illegal year value") {
                Ok(y) if y >= 1 && y != i32::MAX => y,
                _ => {
                    emit_stderr(sys, &format_ul_warnx(program_name, b"illegal year value"));
                    return 1;
                }
            };
            if now_year == year {
                req_day = day_in_year(now_day, now_mon, now_year, reform);
            }
            if month == 0 && req_week == 0 {
                month = now_mon;
                if num_months.is_none() {
                    yflag = true;
                }
            }
        }
        [op1, op2] => {
            month = if let Some(m) = parse_month_name(op1) {
                m
            } else {
                match parse_ul_s32_or_err(program_name, op1, b"illegal month value: use 1-12") {
                    Ok(m) if (1..=12).contains(&m) => m,
                    _ => {
                        emit_stderr(sys, &format_ul_warnx(program_name, b"illegal month value: use 1-12"));
                        return 1;
                    }
                }
            };
            year = match parse_ul_s32_or_err(program_name, op2, b"illegal year value") {
                Ok(y) if y >= 1 && y != i32::MAX => y,
                _ => {
                    emit_stderr(sys, &format_ul_warnx(program_name, b"illegal year value"));
                    return 1;
                }
            };
            if now_year == year {
                req_day = day_in_year(now_day, now_mon, now_year, reform);
            }
        }
        [op1, op2, op3] => {
            let d = match parse_ul_s32_or_err(program_name, op1, b"illegal day value") {
                Ok(d) if (1..=31).contains(&d) => d,
                _ => {
                    emit_stderr(sys, &format_ul_warnx(program_name, b"illegal day value: use 1-31"));
                    return 1;
                }
            };
            month = if let Some(m) = parse_month_name(op2) {
                m
            } else {
                match parse_ul_s32_or_err(program_name, op2, b"illegal month value: use 1-12") {
                    Ok(m) if (1..=12).contains(&m) => m,
                    _ => {
                        emit_stderr(sys, &format_ul_warnx(program_name, b"illegal month value: use 1-12"));
                        return 1;
                    }
                }
            };
            year = match parse_ul_s32_or_err(program_name, op3, b"illegal year value") {
                Ok(y) if y >= 1 && y != i32::MAX => y,
                _ => {
                    emit_stderr(sys, &format_ul_warnx(program_name, b"illegal year value"));
                    return 1;
                }
            };
            let dm = DAYS_IN_MONTH[usize::from(is_leap_year(year, reform))][month as usize];
            if d > dm {
                emit_stderr(
                    sys,
                    &format_ul_warnx(program_name, format!("illegal day value: use 1-{dm}").as_bytes()),
                );
                return 1;
            }
            req_day = day_in_year(d, month, year, reform);
        }
        _ => {
            emit_stderr(sys, &format_ul_warnx(program_name, b"bad usage"));
            return 1;
        }
    }

    if req_week > 0 {
        let mut yday = week_to_day(req_week, year, reform, monday_first);
        let leap = usize::from(is_leap_year(year, reform));
        let mut m = 1i32;
        if yday < 1 {
            emit_stderr(
                sys,
                &format_ul_warnx(
                    program_name,
                    format!("illegal week value: year {year} doesn't have week {req_week}").as_bytes(),
                ),
            );
            return 1;
        }
        while m <= 12 && yday > DAYS_IN_MONTH[leap][m as usize] {
            yday -= DAYS_IN_MONTH[leap][m as usize];
            m += 1;
        }
        if m > 12 && monday_first && req_week != week_number(31, 12, year - 1, reform, true) {
            emit_stderr(
                sys,
                &format_ul_warnx(
                    program_name,
                    format!("illegal week value: year {year} doesn't have week {req_week}").as_bytes(),
                ),
            );
            return 1;
        }
        if month == 0 {
            month = if m > 12 { 1 } else { m };
        }
    }

    let (colors_active, colors) = load_cal_colors(colormode, sys);
    if !colors_active {
        req_day = 0;
        req_week = 0;
    }

    let day_width: usize = if julian { 4 } else { 3 };
    let week_width: usize = if show_weeks {
        day_width * 7 + 3 - 1
    } else {
        day_width * 7 - 1
    };

    let req_year_len = format!("{year:04}").len();
    let header_hint = MONTHS_FULL.iter().any(|m| week_width < m.len() + req_year_len);

    let mut gutter_width: usize = if yflag || big_yflag { 3 } else { 2 };
    if vertical {
        gutter_width = 1;
    }

    let start_month = if yflag { 1 } else { month };
    let header_year = yflag;
    let total_months: usize = if yflag || big_yflag {
        num_months.unwrap_or(12) as usize
    } else {
        num_months.unwrap_or(1) as usize
    };

    let months_in_row = if total_months > 1 {
        match cols_opt {
            ColumnsOpt::Fixed(n) => n,
            ColumnsOpt::MaxThree => {
                if sys.is_tty(1) {
                    let w = sys.tiocgwinsz_fd(1).map(|(_, c)| usize::from(c)).unwrap_or(80);
                    let mw = if julian { 27 } else { 20 };
                    let w = w.max(mw);
                    let extra = ((w / mw) - 1) * gutter_width;
                    let new_n = ((w - extra) / mw).max(1);
                    new_n.min(3)
                } else {
                    3
                }
            }
            ColumnsOpt::Auto => {
                if sys.is_tty(1) {
                    let w = sys.tiocgwinsz_fd(1).map(|(_, c)| usize::from(c)).unwrap_or(80);
                    let mw = if julian { 27 } else { 20 };
                    let w = w.max(mw);
                    let extra = ((w / mw) - 1) * gutter_width;
                    ((w - extra) / mw).max(1)
                } else {
                    3
                }
            }
        }
    } else {
        1
    };

    let mut cur_month = start_month;
    let mut cur_year = year;
    if span_months {
        let new_month = cur_month - (total_months as i32) / 2;
        if new_month < 1 {
            let neg = -new_month;
            cur_year -= (neg / 12) + 1;
            let rem = neg % 12;
            cur_month = 12 - rem;
        } else {
            cur_month = new_month;
        }
    }

    let mut out = String::new();
    if header_year {
        let year_width = months_in_row * week_width + (months_in_row - 1) * gutter_width;
        let ystr = format!("{year:04}");
        center_into(&mut out, &ystr, year_width);
        out.push_str("\n\n");
    }

    let mut months: Vec<CalMonthData> = Vec::with_capacity(total_months);
    for _ in 0..total_months {
        months.push(fill_month(cur_year, cur_month, julian, monday_first, show_weeks, reform));
        cur_month += 1;
        if cur_month > 12 {
            cur_year += 1;
            cur_month = 1;
        }
    }

    let day_headings: String = {
        let names = if julian { WEEKDAYS_JUL_SU0 } else { WEEKDAYS_SU0 };
        let mut s = String::new();
        for i in 0..7 {
            if i > 0 {
                s.push(' ');
            }
            let wd = (i + if monday_first { 1 } else { 0 }) % 7;
            center_into(&mut s, names[wd], day_width - 1);
        }
        s
    };

    let cw: usize = if julian { 3 } else { 2 };
    let firstwork: usize = if monday_first { 0 } else { 1 };

    for (row_idx, chunk) in months.chunks(months_in_row).enumerate() {
        if vertical {
            if row_idx > 0 {
                out.push('\n');
            }
            let month_w = day_width * 6;
            let pad = " ".repeat(day_width + 1);
            if header_hint || header_year {
                push_colored(&mut out, &colors.header, &pad);
                push_seq_start(&mut out, &colors.header);
                for m in chunk {
                    left_into(&mut out, MONTHS_FULL[(m.month - 1) as usize], month_w);
                    out.push_str(&" ".repeat(gutter_width));
                }
                push_seq_end(&mut out, &colors.header);
                if !header_year {
                    out.push('\n');
                    push_seq_start(&mut out, &colors.header);
                    out.push_str(&pad);
                    for m in chunk {
                        left_into(&mut out, &format!("{:04}", m.year), month_w);
                        out.push_str(&" ".repeat(gutter_width));
                    }
                    push_seq_end(&mut out, &colors.header);
                }
            } else {
                push_colored(&mut out, &colors.header, &pad);
                push_seq_start(&mut out, &colors.header);
                for m in chunk {
                    let s = format!("{} {:04}", MONTHS_FULL[(m.month - 1) as usize], m.year);
                    left_into(&mut out, &s, month_w);
                    out.push_str(&" ".repeat(gutter_width));
                }
                push_seq_end(&mut out, &colors.header);
            }
            out.push('\n');

            let mut skip = day_width;
            for i in 0..7usize {
                let wd = (i + if monday_first { 1 } else { 0 }) % 7;
                let wname = if julian { WEEKDAYS_JUL_SU0[wd] } else { WEEKDAYS_SU0[wd] };
                let mut head_cell = String::new();
                left_into(&mut head_cell, wname, day_width - 1);
                push_colored(&mut out, &colors.header, &head_cell);

                let seq = if i < firstwork || i > firstwork + 4 {
                    &colors.weekend
                } else {
                    &colors.workday
                };

                for (mi, m) in chunk.iter().enumerate() {
                    let reqday_m = if m.month == month && m.year == year && req_day > 0 {
                        if julian {
                            req_day
                        } else {
                            req_day + 1 - day_in_year(1, m.month, m.year, reform)
                        }
                    } else {
                        0
                    };
                    for week in 0..6usize {
                        let dval = m.days[i + 7 * week];
                        if dval > 0 {
                            push_seq_start(&mut out, seq);
                            if reqday_m == dval {
                                for _ in 0..skip.saturating_sub(cw) {
                                    out.push(' ');
                                }
                                push_colored(&mut out, &colors.today, &format!("{dval:>cw$}"));
                            } else {
                                out.push_str(&format!("{dval:>skip$}"));
                            }
                            push_seq_end(&mut out, seq);
                        } else {
                            for _ in 0..skip {
                                out.push(' ');
                            }
                        }
                        skip = day_width;
                    }
                    if mi + 1 < chunk.len() {
                        out.push_str(&" ".repeat(gutter_width));
                    }
                }
                out.push('\n');
            }
            if show_weeks {
                for _ in 0..(day_width - 1) {
                    out.push(' ');
                }
                for (mi, m) in chunk.iter().enumerate() {
                    for week in 0..6usize {
                        let wnum = m.weeks[week];
                        if wnum > 0 {
                            let wseq = if req_week != 0 && req_week == wnum {
                                &colors.weeknumber
                            } else {
                                &colors.weeks
                            };
                            if !wseq.is_empty() {
                                for _ in 0..skip.saturating_sub(cw) {
                                    out.push(' ');
                                }
                                push_colored(&mut out, wseq, &format!("{wnum:>cw$}"));
                            } else {
                                out.push_str(&format!("{wnum:>skip$}"));
                            }
                        } else {
                            for _ in 0..skip {
                                out.push(' ');
                            }
                        }
                    }
                    if mi + 1 < chunk.len() {
                        out.push_str(&" ".repeat(gutter_width));
                    }
                }
                out.push('\n');
            }
        } else {
            if header_hint || header_year {
                push_seq_start(&mut out, &colors.header);
                for (mi, m) in chunk.iter().enumerate() {
                    center_into(&mut out, MONTHS_FULL[(m.month - 1) as usize], week_width);
                    if mi + 1 < chunk.len() {
                        out.push_str(&" ".repeat(gutter_width));
                    }
                }
                push_seq_end(&mut out, &colors.header);
                if !header_year {
                    out.push('\n');
                    push_seq_start(&mut out, &colors.header);
                    for (mi, m) in chunk.iter().enumerate() {
                        center_into(&mut out, &format!("{:04}", m.year), week_width);
                        if mi + 1 < chunk.len() {
                            out.push_str(&" ".repeat(gutter_width));
                        }
                    }
                    push_seq_end(&mut out, &colors.header);
                }
            } else {
                push_seq_start(&mut out, &colors.header);
                for (mi, m) in chunk.iter().enumerate() {
                    let s = format!("{} {:04}", MONTHS_FULL[(m.month - 1) as usize], m.year);
                    center_into(&mut out, &s, week_width);
                    if mi + 1 < chunk.len() {
                        out.push_str(&" ".repeat(gutter_width));
                    }
                }
                push_seq_end(&mut out, &colors.header);
            }
            out.push('\n');

            push_seq_start(&mut out, &colors.header);
            for (mi, _) in chunk.iter().enumerate() {
                if show_weeks {
                    let pad_len = if julian { day_width - 1 } else { day_width };
                    for _ in 0..pad_len {
                        out.push(' ');
                    }
                }
                out.push_str(&day_headings);
                if mi + 1 < chunk.len() {
                    out.push_str(&" ".repeat(gutter_width));
                }
            }
            push_seq_end(&mut out, &colors.header);
            out.push('\n');

            for week_line in 0..6usize {
                for (mi, m) in chunk.iter().enumerate() {
                    let reqday_m = if m.month == month && m.year == year && req_day > 0 {
                        if julian {
                            req_day
                        } else {
                            req_day + 1 - day_in_year(1, m.month, m.year, reform)
                        }
                    } else {
                        0
                    };
                    let mut skip = if show_weeks {
                        if m.weeks[week_line] > 0 {
                            let wnum = m.weeks[week_line];
                            let wseq = if req_week != 0 && req_week == wnum {
                                &colors.weeknumber
                            } else {
                                &colors.weeks
                            };
                            push_colored(&mut out, wseq, &format!("{wnum:>2}"));
                        } else {
                            out.push_str("  ");
                        }
                        day_width
                    } else {
                        day_width - 1
                    };

                    for offset in 0..7usize {
                        let dval = m.days[week_line * 7 + offset];
                        let is_workday = offset >= firstwork && offset <= firstwork + 4;
                        let seq = if is_workday {
                            &colors.workday
                        } else {
                            &colors.weekend
                        };
                        if dval > 0 {
                            push_seq_start(&mut out, seq);
                            if reqday_m == dval {
                                for _ in 0..skip.saturating_sub(cw) {
                                    out.push(' ');
                                }
                                push_colored(&mut out, &colors.today, &format!("{dval:>cw$}"));
                            } else {
                                out.push_str(&format!("{dval:>skip$}"));
                            }
                            push_seq_end(&mut out, seq);
                        } else {
                            for _ in 0..skip {
                                out.push(' ');
                            }
                        }
                        if skip < day_width {
                            skip += 1;
                        }
                    }
                    if mi + 1 < chunk.len() {
                        out.push_str(&" ".repeat(gutter_width));
                    }
                }
                out.push('\n');
            }
        }
    }

    match write_stdout_checked(sys, program_name, out.as_bytes(), 1) {
        Ok(()) => 0,
        Err(c) => c,
    }
}
