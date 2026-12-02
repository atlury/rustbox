// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::diag::{
    append_try_help, format_error, format_extra_operand, format_version,
};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::quote::{quote_locale, quote_shell_escape_colon};
use rustbox_core::utmp::{MONTH_ABBR, unix_to_ymd_hms_utc};
use rustbox_sys::Sys;

use crate::common::{
    current_locale, emit_stderr, is_posixly_correct, read_input_or_stdin, write_stdout_checked,
};

const DEBUG_VAL: i32 = 256;
const RESOLUTION_VAL: i32 = 257;
const RFC3339_VAL: i32 = 258;

const SPECS: [OptSpec<'static>; 11] = [
    OptSpec { long: "date", short: Some(b'd'), arg_kind: OptArgKind::Required, val: b'd' as i32 },
    OptSpec { long: "debug", short: None, arg_kind: OptArgKind::None, val: DEBUG_VAL },
    OptSpec { long: "file", short: Some(b'f'), arg_kind: OptArgKind::Required, val: b'f' as i32 },
    OptSpec { long: "iso-8601", short: Some(b'I'), arg_kind: OptArgKind::Optional, val: b'I' as i32 },
    OptSpec { long: "resolution", short: None, arg_kind: OptArgKind::None, val: RESOLUTION_VAL },
    OptSpec { long: "rfc-email", short: Some(b'R'), arg_kind: OptArgKind::None, val: b'R' as i32 },
    OptSpec { long: "rfc-2822", short: None, arg_kind: OptArgKind::None, val: b'R' as i32 },
    OptSpec { long: "rfc-3339", short: None, arg_kind: OptArgKind::Required, val: RFC3339_VAL },
    OptSpec { long: "reference", short: Some(b'r'), arg_kind: OptArgKind::Required, val: b'r' as i32 },
    OptSpec { long: "set", short: Some(b's'), arg_kind: OptArgKind::Required, val: b's' as i32 },
    OptSpec { long: "utc", short: Some(b'u'), arg_kind: OptArgKind::None, val: b'u' as i32 },
];

const EXTRA_UTC_SPECS: [OptSpec<'static>; 14] = [
    OptSpec { long: "date", short: Some(b'd'), arg_kind: OptArgKind::Required, val: b'd' as i32 },
    OptSpec { long: "debug", short: None, arg_kind: OptArgKind::None, val: DEBUG_VAL },
    OptSpec { long: "file", short: Some(b'f'), arg_kind: OptArgKind::Required, val: b'f' as i32 },
    OptSpec { long: "iso-8601", short: Some(b'I'), arg_kind: OptArgKind::Optional, val: b'I' as i32 },
    OptSpec { long: "resolution", short: None, arg_kind: OptArgKind::None, val: RESOLUTION_VAL },
    OptSpec { long: "rfc-email", short: Some(b'R'), arg_kind: OptArgKind::None, val: b'R' as i32 },
    OptSpec { long: "rfc-822", short: None, arg_kind: OptArgKind::None, val: b'R' as i32 },
    OptSpec { long: "rfc-2822", short: None, arg_kind: OptArgKind::None, val: b'R' as i32 },
    OptSpec { long: "rfc-3339", short: None, arg_kind: OptArgKind::Required, val: RFC3339_VAL },
    OptSpec { long: "reference", short: Some(b'r'), arg_kind: OptArgKind::Required, val: b'r' as i32 },
    OptSpec { long: "set", short: Some(b's'), arg_kind: OptArgKind::Required, val: b's' as i32 },
    OptSpec { long: "uct", short: None, arg_kind: OptArgKind::None, val: b'u' as i32 },
    OptSpec { long: "utc", short: Some(b'u'), arg_kind: OptArgKind::None, val: b'u' as i32 },
    OptSpec { long: "universal", short: None, arg_kind: OptArgKind::None, val: b'u' as i32 },
];

const WEEKDAY_ABBR: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const WEEKDAY_FULL: [&str; 7] = [
    "Sunday",
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
];
const MONTH_FULL: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(b" [OPTION]... [+FORMAT]\n  or:  ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " [OPTION]... MMDDhhmm[[CC]YY][.ss]\n",
            "Display date and time in the given FORMAT.\n",
            "With -s, or with MMDDhhmm[[CC]YY][.ss], set the date and time first.\n\n",
            "Mandatory arguments to long options are mandatory for short options too.\n",
            "  -d, --date=STRING\n",
            "         display time described by STRING, not 'now'\n",
            "      --debug\n",
            "         annotate the parsed date,\n",
            "         and warn about questionable usage to standard error\n",
            "  -f, --file=DATEFILE\n",
            "         like --date; once for each line of DATEFILE;\n",
            "         if DATEFILE is -, read names from standard input\n",
            "  -I[FMT], --iso-8601[=FMT]\n",
            "         output date/time in ISO 8601 format.\n",
            "         FMT='date' (default), 'hours', 'minutes', 'seconds', or 'ns'\n",
            "         for date and time to the indicated precision.\n",
            "         Example: 2006-08-14T02:34:56-06:00\n",
            "      --resolution\n",
            "         output the available resolution of timestamps.\n",
            "         Example: 0.000000001\n",
            "  -R, --rfc-email\n",
            "         output date and time in RFC 5322 format.\n",
            "         Example: Mon, 14 Aug 2006 02:34:56 +0000\n",
            "      --rfc-3339=FMT\n",
            "         output date/time in RFC 3339 format.\n",
            "         FMT='date', 'seconds', or 'ns'\n",
            "         for date and time to the indicated precision.\n",
            "         Example: 2006-08-14 02:34:56-06:00\n",
            "  -r, --reference=FILE\n",
            "         display the last modification time of FILE\n",
            "  -s, --set=STRING\n",
            "         set time described by STRING\n",
            "  -u, --utc, --universal\n",
            "         print or set Coordinated Universal Time (UTC)\n",
            "      --help\n",
            "         display this help and exit\n",
            "      --version\n",
            "         output version information and exit\n\n",
            "All options that specify the date to display are mutually exclusive.\n",
            "I.e.: --date, --file, --reference, --resolution.\n\n",
            "FORMAT controls the output.  Interpreted sequences are:\n\n",
            "FORMAT  Example    Description\n\n",
            "  %%    %           a literal %\n",
            "  %n    \\n          a newline\n",
            "  %t    \\t          a tab\n\n",
            "  %C    20          century; like %Y, except omit last two digits\n",
            "  %y    99          year (last two digits; 00..99)\n",
            "  %Y    1999        year\n",
            "  %g    99          year of ISO week number (last 2 digits; 00-99); see %G\n",
            "  %G    1999        year of ISO week number; normally useful only with %V\n\n",
            "  %a    Sun         locale's abbreviated weekday name\n",
            "  %A    Sunday      locale's full weekday name\n",
            "  %b    Mar         locale's abbreviated month name\n",
            "  %h    Mar         same as %b\n",
            "  %B    March       locale's full month name\n",
            "  %m    12          month (01..12)\n",
            "  %d    31          day of month (01..31)\n",
            "  %e     1          day of month, space padded; same as %_d\n",
            "  %D    12/31/99    date (ambiguous); same as %m/%d/%y\n",
            "  %F    1999-12-31  full date; like %+4Y-%m-%d\n",
            "  %x    12/31/99    locale's date (can be ambiguous)\n",
            "  %c    ...         locale's date and time (e.g., Thu Mar  3 23:05 2005)\n\n",
            "  %H    23          hour (00..23)\n",
            "  %I    01          hour (01..12)\n",
            "  %k     8          hour, space padded ( 0..23); same as %_H\n",
            "  %l     9          hour, space padded ( 1..12); same as %_I\n",
            "  %M    59          minute (00..59)\n",
            "  %S    60          second (00..60)\n",
            "  %N    123456789   nanoseconds (000000000..999999999)\n",
            "  %s    1970010100  seconds since the Epoch (1970-01-01 00:00 UTC)\n",
            "  %p    PM          locale's equivalent of AM or PM; blank if not known\n",
            "  %P    am          like %p, but lower case\n",
            "  %r    1:11:04 PM  locale's 12-hour clock time\n",
            "  %R    23:59       24-hour hour and minute; same as %H:%M\n",
            "  %T    23:59:59    time; same as %H:%M:%S\n",
            "  %X    23:59:59    locale's time representation\n\n",
            "  %j    365         day of year (001..366)\n",
            "  %q    4           quarter of year (1..4)\n",
            "  %u    7           day of week (1..7); 1 is Monday\n",
            "  %w    6           day of week (0..6); 0 is Sunday\n",
            "  %U    52          week of year; Sunday as first day of week (00..53)\n",
            "  %V    52          ISO week number; Monday as first day of week (01..53)\n",
            "  %W    52          week of year; Monday as first day of week (00..53)\n\n",
            "  %z     +0400      +hhmm numeric time zone\n",
            "  %:z    +04:00     +hh:mm numeric time zone\n",
            "  %::z   +04:00:00  +hh:mm:ss numeric time zone\n",
            "  %:::z  +04        numeric time zone to necessary precision; with :\n",
            "  %Z     EDT        alphabetic time zone abbreviation\n\n",
            "By default, date pads numeric fields with zeroes.\n",
            "The following optional flags may follow '%':\n\n",
            "  -  (hyphen) do not pad the field\n",
            "  _  (underscore) pad with spaces\n",
            "  0  (zero) pad with zeros\n",
            "  +  pad with zeros, and put '+' before future years with >4 digits\n",
            "  ^  use upper case if possible\n",
            "  #  use opposite case if possible\n\n",
            "After any flags comes an optional field width, as a decimal number;\n",
            "then an optional modifier, which is either\n",
            "E to use the locale's alternate representations if available, or\n",
            "O to use the locale's alternate numeric symbols if available.\n\n",
            "Examples:\n",
            "Convert seconds since the Epoch (1970-01-01 UTC) to a date\n",
            "  $ date --date='@2147483647'\n\n",
            "Show the time on the west coast of the US (use tzselect(1) to find TZ)\n",
            "  $ TZ='America/Los_Angeles' date\n\n",
            "Show the local time for 9AM next Friday on the west coast of the US\n",
            "  $ date --date='TZ=\"America/Los_Angeles\" 09:00 next Fri'\n\n",
            "Report bugs to: <bug-coreutils@gnu.org>.\n",
            "GNU coreutils home page: <https://www.gnu.org/software/coreutils/>\n",
            "General help using GNU software: <https://www.gnu.org/gethelp/>\n",
            "Full documentation <https://www.gnu.org/software/coreutils/date>\n",
            "or available locally via: info '(coreutils) date invocation'\n",
        )
        .as_bytes(),
    );
    out
}

fn is_leap(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0)
}

fn days_in_month(y: i64, m: u8) -> u8 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap(y) {
                29
            } else {
                28
            }
        }
        _ => 30,
    }
}

fn days_from_civil(y: i64, m: u8, d: u8) -> i64 {
    let m_i = i64::from(m);
    let d_i = i64::from(d);
    let y_adj = y - i64::from(m_i <= 2);
    let era = if y_adj >= 0 { y_adj } else { y_adj - 399 } / 400;
    let yoe = y_adj - era * 400;
    let doy = (153 * (m_i + if m_i > 2 { -3 } else { 9 }) + 2) / 5 + d_i - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn parse_uint(s: &[u8]) -> Option<(i64, usize)> {
    let mut i = 0usize;
    let mut val = 0i64;
    while i < s.len() && s[i].is_ascii_digit() {
        val = val.checked_mul(10)?.checked_add(i64::from(s[i] - b'0'))?;
        i += 1;
    }
    if i == 0 { None } else { Some((val, i)) }
}

fn parse_signed_int(s: &[u8]) -> Option<(i64, usize)> {
    let mut i = 0usize;
    let neg = if s.first() == Some(&b'-') {
        i = 1;
        true
    } else if s.first() == Some(&b'+') {
        i = 1;
        false
    } else {
        false
    };
    let (v, len) = parse_uint(&s[i..])?;
    Some((if neg { -v } else { v }, i + len))
}

fn parse_weekday_name(word: &[u8]) -> Option<i64> {
    let lower: Vec<u8> = word.iter().map(|b| b.to_ascii_lowercase()).collect();
    match lower.as_slice() {
        b"sun" | b"sunday" => Some(0),
        b"mon" | b"monday" => Some(1),
        b"tue" | b"tues" | b"tuesday" => Some(2),
        b"wed" | b"wednesday" => Some(3),
        b"thu" | b"thur" | b"thurs" | b"thursday" => Some(4),
        b"fri" | b"friday" => Some(5),
        b"sat" | b"saturday" => Some(6),
        _ => None,
    }
}

fn parse_tz_offset(tz_env: &[u8]) -> Option<(i32, &[u8])> {
    if tz_env.is_empty() || tz_env.starts_with(b"UTC") || tz_env.starts_with(b"GMT") {
        let abbr = if tz_env.starts_with(b"GMT") { b"GMT".as_slice() } else { b"UTC".as_slice() };
        return Some((0, abbr));
    }
    None
}

fn parse_date_string(raw: &[u8], now: (i64, i64)) -> Option<(i64, i64)> {
    let trimmed = raw.trim_ascii();
    if trimmed.is_empty() {
        return Some((unix_midnight(now.0), 0));
    }
    if let Some(after_at) = trimmed.strip_prefix(b"@") {
        let (sec, len) = parse_signed_int(after_at)?;
        let rest = &after_at[len..];
        let ns = if let Some(frac) = rest.strip_prefix(b".") {
            let mut val = 0i64;
            let mut digits = 0usize;
            for &b in frac {
                if !b.is_ascii_digit() {
                    return None;
                }
                if digits < 9 {
                    val = val * 10 + i64::from(b - b'0');
                }
                digits += 1;
            }
            while digits < 9 {
                val *= 10;
                digits += 1;
            }
            val
        } else if rest.is_empty() {
            0
        } else {
            return None;
        };
        return Some((sec, ns));
    }

    // Standard YYYY-MM-DD[ T HH:MM[:SS]]
    if trimmed.len() >= 10 && trimmed[4] == b'-' && trimmed[7] == b'-' {
        let y = parse_uint(&trimmed[0..4]).filter(|(_, l)| *l == 4)?.0;
        let m = parse_uint(&trimmed[5..7]).filter(|(_, l)| *l == 2)?.0 as u8;
        let d = parse_uint(&trimmed[8..10]).filter(|(_, l)| *l == 2)?.0 as u8;
        if !(1..=12).contains(&m) || d == 0 || d > days_in_month(y, m) {
            return None;
        }
        let mut h = 0i64;
        let mut min = 0i64;
        let mut sec = 0i64;
        let mut rest = trimmed[10..].trim_ascii_start();
        if let Some(after_t) = rest.strip_prefix(b"T") {
            rest = after_t;
        }
        if !rest.is_empty() {
            let (hh, hl) = parse_uint(rest)?;
            h = hh;
            rest = &rest[hl..];
            let after_c = rest.strip_prefix(b":")?;
            let (mm, ml) = parse_uint(after_c)?;
            min = mm;
            rest = &after_c[ml..];
            if let Some(after_c2) = rest.strip_prefix(b":") {
                let (ss, sl) = parse_uint(after_c2)?;
                sec = ss;
                rest = &after_c2[sl..];
            }
            if !rest.is_empty() && rest != b"Z" && rest != b"UTC" {
                return None;
            }
        }
        let days = days_from_civil(y, m, d);
        return Some((days * 86400 + h * 3600 + min * 60 + sec, 0));
    }

    // Relative keywords / weekday expressions
    let words: Vec<&[u8]> = trimmed
        .split(|&b| b.is_ascii_whitespace())
        .filter(|w| !w.is_empty())
        .collect();
    if words.len() == 1 {
        let low: Vec<u8> = words[0].iter().map(|b| b.to_ascii_lowercase()).collect();
        match low.as_slice() {
            b"now" => return Some(now),
            b"today" => return Some((unix_midnight(now.0), 0)),
            b"tomorrow" => return Some((unix_midnight(now.0) + 86400, 0)),
            b"yesterday" => return Some((unix_midnight(now.0) - 86400, 0)),
            _ => {
                if let Some(target_w) = parse_weekday_name(&low) {
                    let cur_w = (now.0.div_euclid(86400) + 4).rem_euclid(7);
                    let mut delta = (target_w - cur_w).rem_euclid(7);
                    if delta == 0 {
                        delta = 7;
                    }
                    return Some((unix_midnight(now.0) + delta * 86400, 0));
                }
            }
        }
    } else if words.len() == 2 {
        let w0: Vec<u8> = words[0].iter().map(|b| b.to_ascii_lowercase()).collect();
        if let Some(target_w) = parse_weekday_name(words[1]) {
            let cur_w = (now.0.div_euclid(86400) + 4).rem_euclid(7);
            let delta = match w0.as_slice() {
                b"next" | b"this" => {
                    let d = (target_w - cur_w).rem_euclid(7);
                    if d == 0 { 7 } else { d }
                }
                b"last" => {
                    let d = (cur_w - target_w).rem_euclid(7);
                    -(if d == 0 { 7 } else { d })
                }
                _ => return None,
            };
            return Some((unix_midnight(now.0) + delta * 86400, 0));
        }
    }
    None
}

fn unix_midnight(sec: i64) -> i64 {
    sec.div_euclid(86400) * 86400
}

fn day_of_year(y: i64, m: u8, d: u8) -> u16 {
    let mut doy = u16::from(d);
    for mm in 1..m {
        doy += u16::from(days_in_month(y, mm));
    }
    doy
}

fn pad_num(out: &mut Vec<u8>, val: i64, default_width: usize, flag: u8, width: Option<usize>) {
    let neg = val < 0;
    let abs_s = format!("{}", val.unsigned_abs());
    let w = width.unwrap_or(default_width);
    let pad_ch = match flag {
        b'-' => None,
        b'_' => Some(b' '),
        _ => Some(b'0'),
    };
    if neg {
        out.push(b'-');
    } else if flag == b'+' && w >= 4 && abs_s.len() > 4 {
        out.push(b'+');
    }
    if let Some(pch) = pad_ch {
        let total = abs_s.len() + usize::from(neg);
        if total < w {
            out.resize(out.len() + (w - total), pch);
        }
    }
    out.extend_from_slice(abs_s.as_bytes());
}

pub(crate) fn format_date(sec: i64, ns: i64, fmt: &[u8], tz_abbr: &[u8]) -> Vec<u8> {
    let (year, month, day, hour, min, second) = unix_to_ymd_hms_utc(sec);
    let wday = ((sec.div_euclid(86400) + 4).rem_euclid(7)) as usize; // 0 = Sun
    let iso_u = if wday == 0 { 7 } else { wday };
    let yday = day_of_year(year, month, day);
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < fmt.len() {
        if fmt[i] != b'%' || i + 1 >= fmt.len() {
            out.push(fmt[i]);
            i += 1;
            continue;
        }
        i += 1;
        let mut flag = 0u8;
        while i < fmt.len() && matches!(fmt[i], b'-' | b'_' | b'0' | b'+' | b'^' | b'#') {
            flag = fmt[i];
            i += 1;
        }
        let mut width: Option<usize> = None;
        if i < fmt.len() && fmt[i].is_ascii_digit() {
            let mut w = 0usize;
            while i < fmt.len() && fmt[i].is_ascii_digit() {
                w = w.saturating_mul(10).saturating_add(usize::from(fmt[i] - b'0'));
                i += 1;
            }
            width = Some(w);
        }
        let mut colons = 0u8;
        while i < fmt.len() && fmt[i] == b':' {
            colons += 1;
            i += 1;
        }
        if i < fmt.len() && matches!(fmt[i], b'E' | b'O') {
            i += 1;
        }
        if i >= fmt.len() {
            break;
        }
        let spec = fmt[i];
        i += 1;
        match spec {
            b'%' => out.push(b'%'),
            b'n' => out.push(b'\n'),
            b't' => out.push(b'\t'),
            b'Y' => pad_num(&mut out, year, 4, flag, width),
            b'y' => pad_num(&mut out, year.rem_euclid(100), 2, flag, width),
            b'C' => pad_num(&mut out, year.div_euclid(100), 2, flag, width),
            b'm' => pad_num(&mut out, i64::from(month), 2, flag, width),
            b'd' => pad_num(&mut out, i64::from(day), 2, flag, width),
            b'e' => pad_num(&mut out, i64::from(day), 2, if flag == 0 { b'_' } else { flag }, width),
            b'H' => pad_num(&mut out, i64::from(hour), 2, flag, width),
            b'k' => pad_num(&mut out, i64::from(hour), 2, if flag == 0 { b'_' } else { flag }, width),
            b'I' => {
                let h12 = if hour % 12 == 0 { 12 } else { hour % 12 };
                pad_num(&mut out, i64::from(h12), 2, flag, width);
            }
            b'l' => {
                let h12 = if hour % 12 == 0 { 12 } else { hour % 12 };
                pad_num(&mut out, i64::from(h12), 2, if flag == 0 { b'_' } else { flag }, width);
            }
            b'M' => pad_num(&mut out, i64::from(min), 2, flag, width),
            b'S' => pad_num(&mut out, i64::from(second), 2, flag, width),
            b'N' => {
                let s = format!("{ns:09}");
                let len = width.unwrap_or(9).min(9);
                out.extend_from_slice(&s.as_bytes()[..len]);
            }
            b's' => pad_num(&mut out, sec, 1, b'-', width),
            b'j' => pad_num(&mut out, i64::from(yday), 3, flag, width),
            b'q' => pad_num(&mut out, i64::from((month - 1) / 3 + 1), 1, b'-', width),
            b'u' => pad_num(&mut out, iso_u as i64, 1, b'-', width),
            b'w' => pad_num(&mut out, wday as i64, 1, b'-', width),
            b'U' => {
                let wk = (i64::from(yday) + 6 - wday as i64) / 7;
                pad_num(&mut out, wk, 2, flag, width);
            }
            b'W' => {
                let wk = (i64::from(yday) + 6 - (iso_u as i64 - 1)) / 7;
                pad_num(&mut out, wk, 2, flag, width);
            }
            b'V' | b'G' | b'g' => {
                let wk = ((i64::from(yday) - iso_u as i64 + 10) / 7).clamp(1, 53);
                if spec == b'V' {
                    pad_num(&mut out, wk, 2, flag, width);
                } else if spec == b'G' {
                    pad_num(&mut out, year, 4, flag, width);
                } else {
                    pad_num(&mut out, year.rem_euclid(100), 2, flag, width);
                }
            }
            b'a' => out.extend_from_slice(WEEKDAY_ABBR[wday].as_bytes()),
            b'A' => out.extend_from_slice(WEEKDAY_FULL[wday].as_bytes()),
            b'b' | b'h' => out.extend_from_slice(MONTH_ABBR[usize::from(month - 1)]),
            b'B' => out.extend_from_slice(MONTH_FULL[usize::from(month - 1)].as_bytes()),
            b'p' => out.extend_from_slice(if hour < 12 { b"AM" } else { b"PM" }),
            b'P' => out.extend_from_slice(if hour < 12 { b"am" } else { b"pm" }),
            b'z' => match colons {
                0 => out.extend_from_slice(b"+0000"),
                1 => out.extend_from_slice(b"+00:00"),
                2 => out.extend_from_slice(b"+00:00:00"),
                _ => out.extend_from_slice(b"+00"),
            },
            b'Z' => out.extend_from_slice(tz_abbr),
            b'F' => out.extend_from_slice(&format_date(sec, ns, b"%Y-%m-%d", tz_abbr)),
            b'T' | b'X' => out.extend_from_slice(&format_date(sec, ns, b"%H:%M:%S", tz_abbr)),
            b'R' => out.extend_from_slice(&format_date(sec, ns, b"%H:%M", tz_abbr)),
            b'D' | b'x' => out.extend_from_slice(&format_date(sec, ns, b"%m/%d/%y", tz_abbr)),
            b'r' => out.extend_from_slice(&format_date(sec, ns, b"%I:%M:%S %p", tz_abbr)),
            b'c' => out.extend_from_slice(&format_date(sec, ns, b"%a %b %e %H:%M:%S %Y", tz_abbr)),
            other => {
                out.push(b'%');
                out.push(other);
            }
        }
    }
    out
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let _ = SPECS;
    let locale = current_locale(sys);
    let parsed = match parse_getopt_long(
        program_name,
        args,
        &EXTRA_UTC_SPECS,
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

    let mut date_str: Option<&[u8]> = None;
    let mut batch_file: Option<&[u8]> = None;
    let mut ref_file: Option<&[u8]> = None;
    let mut set_str: Option<&[u8]> = None;
    let mut resolution = false;
    let mut fmt_override: Option<&[u8]> = None;
    let mut utc = false;
    let mut source_count = 0usize;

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
                let text = format_version("date", &["David MacKenzie"]);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Option { val, arg } => match val {
                x if x == b'd' as i32 => {
                    date_str = arg;
                    source_count += 1;
                }
                x if x == b'f' as i32 => {
                    batch_file = arg;
                    source_count += 1;
                }
                x if x == b'r' as i32 => {
                    ref_file = arg;
                    source_count += 1;
                }
                RESOLUTION_VAL => {
                    resolution = true;
                    source_count += 1;
                }
                x if x == b's' as i32 => set_str = arg,
                x if x == b'u' as i32 => utc = true,
                x if x == b'R' as i32 => fmt_override = Some(b"%a, %d %b %Y %H:%M:%S %z"),
                x if x == b'I' as i32 => {
                    fmt_override = Some(match arg.unwrap_or(b"date") {
                        b"date" | b"" => b"%Y-%m-%d",
                        b"hours" => b"%Y-%m-%dT%H%:z",
                        b"minutes" => b"%Y-%m-%dT%H:%M%:z",
                        b"seconds" => b"%Y-%m-%dT%H:%M:%S%:z",
                        b"ns" => b"%Y-%m-%dT%H:%M:%S,%N%:z",
                        bad => {
                            let mut msg = Vec::from(&b"invalid argument "[..]);
                            msg.extend_from_slice(&quote_locale(bad, locale));
                            msg.extend_from_slice(b" for '--iso-8601'");
                            let mut err = format_error(program_name, None, &msg);
                            append_try_help(&mut err, program_name);
                            emit_stderr(sys, &err);
                            return 1;
                        }
                    });
                }
                RFC3339_VAL => {
                    fmt_override = Some(match arg.unwrap_or_default() {
                        b"date" => b"%Y-%m-%d",
                        b"seconds" => b"%Y-%m-%d %H:%M:%S%:z",
                        b"ns" => b"%Y-%m-%d %H:%M:%S.%N%:z",
                        bad => {
                            let mut msg = Vec::from(&b"invalid argument "[..]);
                            msg.extend_from_slice(&quote_locale(bad, locale));
                            msg.extend_from_slice(b" for '--rfc-3339'");
                            let mut err = format_error(program_name, None, &msg);
                            append_try_help(&mut err, program_name);
                            emit_stderr(sys, &err);
                            return 1;
                        }
                    });
                }
                DEBUG_VAL | _ => {}
            },
        }
    }

    if source_count > 1 {
        let mut err = format_error(
            program_name,
            None,
            b"the options to specify dates for printing are mutually exclusive",
        );
        append_try_help(&mut err, program_name);
        emit_stderr(sys, &err);
        return 1;
    }

    let format_bytes: &[u8] = if parsed.operands.is_empty() {
        fmt_override.unwrap_or(b"%a %b %e %H:%M:%S %Z %Y")
    } else if let Some(after_plus) = parsed.operands[0].strip_prefix(b"+") {
        if parsed.operands.len() > 1 {
            emit_stderr(
                sys,
                &format_extra_operand(program_name, parsed.operands[1], locale),
            );
            return 1;
        }
        after_plus
    } else {
        if parsed.operands.len() > 1 {
            emit_stderr(
                sys,
                &format_extra_operand(program_name, parsed.operands[1], locale),
            );
            return 1;
        }
        emit_stderr(sys, &format_error(program_name, Some(1), b"cannot set date"));
        return 1;
    };

    if resolution {
        return match write_stdout_checked(sys, program_name, b"0.000000001\n", 1) {
            Ok(()) => 0,
            Err(code) => code,
        };
    }

    let _ = set_str;
    let tz_env = if utc {
        b"UTC".to_vec()
    } else {
        sys.env_var(b"TZ").unwrap_or_default()
    };
    let tz_abbr = parse_tz_offset(&tz_env).map_or(b"UTC".as_slice(), |p| p.1);
    let now = sys.clock_realtime_timespec().unwrap_or((0, 0));

    if let Some(bf) = batch_file {
        let data = match read_input_or_stdin(bf, sys) {
            Ok(d) => d,
            Err(errno) => {
                emit_stderr(
                    sys,
                    &format_error(program_name, Some(errno), &quote_shell_escape_colon(bf, locale)),
                );
                return 1;
            }
        };
        let mut out = Vec::new();
        let mut ok = true;
        for line in data.split(|&b| b == b'\n') {
            if line.is_empty() && data.ends_with(b"\n") {
                continue;
            }
            if let Some((sec, ns)) = parse_date_string(line, now) {
                out.extend_from_slice(&format_date(sec, ns, format_bytes, tz_abbr));
                out.push(b'\n');
            } else {
                let mut msg = Vec::from(&b"invalid date "[..]);
                msg.extend_from_slice(&quote_locale(line, locale));
                emit_stderr(sys, &format_error(program_name, None, &msg));
                ok = false;
            }
        }
        if !out.is_empty() {
            if let Err(code) = write_stdout_checked(sys, program_name, &out, 1) {
                return code;
            }
        }
        return i32::from(!ok);
    }

    let (sec, ns) = if let Some(rf) = ref_file {
        match sys.stat(rf, true) {
            Ok(st) => (st.mtime_sec, st.mtime_nsec),
            Err(errno) => {
                emit_stderr(
                    sys,
                    &format_error(program_name, Some(errno), &quote_shell_escape_colon(rf, locale)),
                );
                return 1;
            }
        }
    } else if let Some(ds) = date_str {
        let Some(t) = parse_date_string(ds, now) else {
            let mut msg = Vec::from(&b"invalid date "[..]);
            msg.extend_from_slice(&quote_locale(ds, locale));
            emit_stderr(sys, &format_error(program_name, None, &msg));
            return 1;
        };
        t
    } else {
        now
    };

    let mut out = format_date(sec, ns, format_bytes, tz_abbr);
    out.push(b'\n');
    match write_stdout_checked(sys, program_name, &out, 1) {
        Ok(()) => 0,
        Err(code) => code,
    }
}
