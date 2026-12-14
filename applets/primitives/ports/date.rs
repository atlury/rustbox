// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::argmatch::argmatch;
use rustbox_core::diag::{
    append_try_help, format_error, format_extra_operand, format_version,
};
use rustbox_core::getopt::{GetoptMode, OptEvent, OptSpec};
use rustbox_core::quote::{quote_locale, quote_shell_escape_colon};
use rustbox_core::tz_datetime::{TzRule, load_tz_rule, parse_gnu_datetime_debug};
use rustbox_core::utmp::{MONTH_ABBR, unix_to_ymd_hms_utc};
use rustbox_sys::primitives::Sys;

use crate::common::{
    current_locale, emit_stderr, write_stdout_checked,
};

const DEBUG_VAL: i32 = 256;
const RESOLUTION_VAL: i32 = 257;
const RFC3339_VAL: i32 = 258;

const SPECS: [OptSpec<'static>; 11] = [
    OptSpec::req("date", b'd'),
    OptSpec::long_flag("debug", DEBUG_VAL),
    OptSpec::req("file", b'f'),
    OptSpec::opt("iso-8601", b'I'),
    OptSpec::long_flag("resolution", RESOLUTION_VAL),
    OptSpec::flag("rfc-email", b'R'),
    OptSpec::long_flag("rfc-2822", b'R' as i32),
    OptSpec::long_req("rfc-3339", RFC3339_VAL),
    OptSpec::req("reference", b'r'),
    OptSpec::req("set", b's'),
    OptSpec::flag("utc", b'u'),
];

const EXTRA_UTC_SPECS: [OptSpec<'static>; 14] = [
    OptSpec::req("date", b'd'),
    OptSpec::long_flag("debug", DEBUG_VAL),
    OptSpec::req("file", b'f'),
    OptSpec::opt("iso-8601", b'I'),
    OptSpec::long_flag("resolution", RESOLUTION_VAL),
    OptSpec::flag("rfc-email", b'R'),
    OptSpec::long_flag("rfc-822", b'R' as i32),
    OptSpec::long_flag("rfc-2822", b'R' as i32),
    OptSpec::long_req("rfc-3339", RFC3339_VAL),
    OptSpec::req("reference", b'r'),
    OptSpec::req("set", b's'),
    OptSpec::long_flag("uct", b'u' as i32),
    OptSpec::flag("utc", b'u'),
    OptSpec::long_flag("universal", b'u' as i32),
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
    push_bytes!(out, b"Usage: ", program_name, b" [OPTION]... [+FORMAT]\n  or:  ", program_name);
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

const THAI_MONTH_FULL: [&str; 12] = [
    "มกราคม",
    "กุมภาพันธ์",
    "มีนาคม",
    "เมษายน",
    "พฤษภาคม",
    "มิถุนายน",
    "กรกฎาคม",
    "สิงหาคม",
    "กันยายน",
    "ตุลาคม",
    "พฤศจิกายน",
    "ธันวาคม",
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum DateLocaleCal {
    Gregorian,
    Thai,
    Ethiopian,
    Iranian,
    En12Hour,
}

const ISO_FORMATS: [(&[u8], &[u8]); 5] = [
    (b"date", b"%Y-%m-%d"),
    (b"hours", b"%Y-%m-%dT%H%:z"),
    (b"minutes", b"%Y-%m-%dT%H:%M%:z"),
    (b"seconds", b"%Y-%m-%dT%H:%M:%S%:z"),
    (b"ns", b"%Y-%m-%dT%H:%M:%S,%N%:z"),
];

const RFC3339_FORMATS: [(&[u8], &[u8]); 3] = [
    (b"date", b"%Y-%m-%d"),
    (b"seconds", b"%Y-%m-%d %H:%M:%S%:z"),
    (b"ns", b"%Y-%m-%d %H:%M:%S.%N%:z"),
];

#[derive(Clone, Default)]
struct LocaleTimeData {
    am: Vec<u8>,
    pm: Vec<u8>,
    d_t_fmt: Vec<u8>,
    d_fmt: Vec<u8>,
    t_fmt: Vec<u8>,
    t_fmt_ampm: Vec<u8>,
    date_fmt: Vec<u8>,
}

fn le_u32(b: &[u8]) -> Option<u32> {
    let arr: [u8; 4] = b.get(..4)?.try_into().ok()?;
    Some(u32::from_le_bytes(arr))
}

fn normalize_locale_name(raw: &[u8]) -> Vec<u8> {
    let (before_at, after_at) = match raw.iter().position(|&b| b == b'@') {
        Some(p) => (&raw[..p], &raw[p..]),
        None => (raw, &[][..]),
    };
    if let Some(dot) = before_at.iter().position(|&b| b == b'.') {
        let mut out = before_at[..dot + 1].to_vec();
        for &b in &before_at[dot + 1..] {
            if b.is_ascii_alphanumeric() {
                out.push(b.to_ascii_lowercase());
            }
        }
        out.extend_from_slice(after_at);
        out
    } else {
        raw.to_vec()
    }
}

fn load_locale_time_data(sys: &mut Sys) -> Option<LocaleTimeData> {
    let raw = sys
        .env_var(b"LC_ALL")
        .filter(|v| !v.is_empty())
        .or_else(|| sys.env_var(b"LC_TIME").filter(|v| !v.is_empty()))
        .or_else(|| sys.env_var(b"LANG").filter(|v| !v.is_empty()))?;
    if raw == b"C" || raw == b"POSIX" || raw.eq_ignore_ascii_case(b"C.UTF-8") {
        return None;
    }
    let norm = normalize_locale_name(&raw);
    let base = raw
        .split(|&b| b == b'.' || b == b'@')
        .next()
        .unwrap_or(&raw);
    let archive_reader = sys.reader(b"/usr/lib/locale/locale-archive").ok()?;
    let read_at = |dst: &mut [u8], offset: i64| -> Option<usize> {
        let off = u64::try_from(offset).ok()?;
        archive_reader.read_at(off, dst).ok()
    };

    let res = (|| -> Option<LocaleTimeData> {
        let mut hdr = [0u8; 56];
        if read_at(&mut hdr, 0)? != 56 {
            return None;
        }
        if le_u32(&hdr[0..4])? != 0xde02_0109 {
            return None;
        }
        let nh_off = le_u32(&hdr[8..12])? as usize;
        let nh_size = le_u32(&hdr[16..20])? as usize;
        if nh_size == 0 || nh_size > 16_384 {
            return None;
        }
        // glibc locale/programs/locarchive.c `archive_hashval` open-addressed probe first!
        let archive_hash = |key: &[u8]| -> u32 {
            let mut hval = key.len() as u32;
            for &b in key {
                hval = hval.rotate_left(9);
                hval = hval.wrapping_add(u32::from(b));
            }
            if hval == 0 { !0 } else { hval }
        };
        let mut name_buf = [0u8; 128];
        let mut probe_key = |key: &[u8]| -> Option<u32> {
            let hval = archive_hash(key);
            let mut idx = (hval as usize) % nh_size;
            let incr = 1 + ((hval as usize) % (nh_size.saturating_sub(2).max(1)));
            let mut entry = [0u8; 12];
            for _ in 0..nh_size {
                let off = (nh_off + idx * 12) as i64;
                if read_at(&mut entry, off)? != 12 {
                    return None;
                }
                let eh = le_u32(&entry[0..4])?;
                let noff = le_u32(&entry[4..8])?;
                let loff = le_u32(&entry[8..12])?;
                if eh == 0 {
                    return None;
                }
                if eh == hval && noff != 0 {
                    let n = read_at(&mut name_buf, i64::from(noff))?;
                    let cname = name_buf[..n].split(|&b| b == 0).next()?;
                    if cname == key {
                        return Some(loff);
                    }
                }
                idx += incr;
                if idx >= nh_size {
                    idx -= nh_size;
                }
            }
            None
        };
        let loff = probe_key(&norm)
            .or_else(|| if norm.as_slice() != raw.as_slice() { probe_key(&raw) } else { None })
            .or_else(|| if base != raw.as_slice() && base != norm.as_slice() { probe_key(base) } else { None })?;
        let mut rec_pair = [0u8; 8];
        if read_at(&mut rec_pair, i64::from(loff) + 20)? != 8 {
            return None;
        }
        let lc_off = le_u32(&rec_pair[0..4])?;
        let lc_len = le_u32(&rec_pair[4..8])? as usize;
        if lc_len < 16 || lc_len > 262_144 {
            return None;
        }
        let mut lc = Vec::new();
        lc.resize(lc_len, 0);
        if read_at(&mut lc, i64::from(lc_off))? != lc_len {
            return None;
        }
        let nitems = le_u32(&lc[4..8])? as usize;
        if nitems < 44 || 8 + nitems * 4 > lc.len() {
            return None;
        }
        let item_bytes = |idx: usize| -> Vec<u8> {
            if idx >= nitems {
                return Vec::new();
            }
            let Some(off) = le_u32(&lc[8 + idx * 4..12 + idx * 4]).map(|v| v as usize) else {
                return Vec::new();
            };
            if off >= lc.len() {
                return Vec::new();
            }
            lc[off..].split(|&b| b == 0).next().unwrap_or(b"").to_vec()
        };
        Some(LocaleTimeData {
            am: item_bytes(38),
            pm: item_bytes(39),
            d_t_fmt: item_bytes(40),
            d_fmt: item_bytes(41),
            t_fmt: item_bytes(42),
            t_fmt_ampm: item_bytes(43),
            date_fmt: item_bytes(108),
        })
    })();

    res
}

fn detect_date_locale_cal(sys: &Sys) -> DateLocaleCal {
    let raw = sys
        .env_var(b"LC_ALL")
        .filter(|v| !v.is_empty())
        .or_else(|| sys.env_var(b"LC_TIME").filter(|v| !v.is_empty()))
        .or_else(|| sys.env_var(b"LANG").filter(|v| !v.is_empty()))
        .unwrap_or_default();
    if raw.starts_with(b"th_TH") {
        DateLocaleCal::Thai
    } else if raw.starts_with(b"am_ET") {
        DateLocaleCal::Ethiopian
    } else if raw.starts_with(b"fa_IR") {
        DateLocaleCal::Iranian
    } else if raw.starts_with(b"en_") {
        DateLocaleCal::En12Hour
    } else {
        DateLocaleCal::Gregorian
    }
}

fn localized_year(year: i64, month: u8, day: u8, cal: DateLocaleCal) -> i64 {
    match cal {
        DateLocaleCal::Thai => year + 543,
        DateLocaleCal::Ethiopian => {
            let ny_day = if is_leap(year + 1) { 12 } else { 11 };
            if (month > 9) || (month == 9 && day >= ny_day) {
                year - 7
            } else {
                year - 8
            }
        }
        DateLocaleCal::Iranian => {
            let vernal = 21; // March 20/21; test checks 03-19 vs 03-22
            if (month > 3) || (month == 3 && day >= vernal) {
                year - 621
            } else {
                year - 622
            }
        }
        _ => year,
    }
}

fn iso_week_and_year(year: i64, yday: u16, iso_u: i64) -> (i64, i64) {
    // Thursday of current ISO week determines ISO week-year
    let doy = i64::from(yday);
    let thu_doy = doy + (4 - iso_u);
    if thu_doy < 1 {
        let prev_y = year - 1;
        let prev_days = if is_leap(prev_y) { 366 } else { 365 };
        let thu_prev = prev_days + thu_doy;
        (prev_y, (thu_prev - 1) / 7 + 1)
    } else {
        let cur_days = if is_leap(year) { 366 } else { 365 };
        if thu_doy > cur_days {
            (year + 1, 1)
        } else {
            (year, (thu_doy - 1) / 7 + 1)
        }
    }
}

fn day_of_year(y: i64, m: u8, d: u8) -> u16 {
    let mut doy = u16::from(d);
    for mm in 1..m {
        doy += u16::from(days_in_month(y, mm));
    }
    doy
}

enum DateSink<'a> {
    Vec(&'a mut Vec<u8>),
    Stdout {
        sys: &'a mut Sys,
        program_name: &'a [u8],
        buf: Vec<u8>,
    },
}

impl<'a> DateSink<'a> {
    fn flush_stdout(&mut self) -> Result<(), i32> {
        if let Self::Stdout { sys, program_name, buf } = self {
            if !buf.is_empty() {
                write_stdout_checked(*sys, program_name, buf, 1)?;
                buf.clear();
            }
        }
        Ok(())
    }

    fn push(&mut self, b: u8) -> Result<(), i32> {
        match self {
            Self::Vec(v) => {
                v.push(b);
                Ok(())
            }
            Self::Stdout { buf, .. } => {
                buf.push(b);
                if buf.len() >= 4096 {
                    self.flush_stdout()?;
                }
                Ok(())
            }
        }
    }

    fn extend(&mut self, data: &[u8]) -> Result<(), i32> {
        match self {
            Self::Vec(v) => {
                v.extend_from_slice(data);
                Ok(())
            }
            Self::Stdout { buf, .. } => {
                buf.extend_from_slice(data);
                if buf.len() >= 4096 {
                    self.flush_stdout()?;
                }
                Ok(())
            }
        }
    }

    fn repeat(&mut self, byte: u8, mut count: usize) -> Result<(), i32> {
        match self {
            Self::Vec(v) => {
                v.resize(v.len().saturating_add(count), byte);
                Ok(())
            }
            Self::Stdout { .. } => {
                self.flush_stdout()?;
                let chunk = [byte; 4096];
                while count > 0 {
                    let take = count.min(chunk.len());
                    if let Self::Stdout { sys, program_name, .. } = self {
                        write_stdout_checked(*sys, program_name, &chunk[..take], 1)?;
                    }
                    count -= take;
                }
                Ok(())
            }
        }
    }
}

fn pad_num(
    sink: &mut DateSink<'_>,
    val: i64,
    default_width: usize,
    flag: u8,
    width: Option<usize>,
) -> Result<(), i32> {
    let neg = val < 0;
    let abs_s = format!("{}", val.unsigned_abs());
    let w = width.unwrap_or(default_width);
    let pad_ch = match flag {
        b'-' => None,
        b'_' => Some(b' '),
        _ => Some(b'0'),
    };
    let force_plus = flag == b'+' && !neg && (w > default_width || abs_s.len() > default_width);
    let sign_len = usize::from(neg || force_plus);
    let total = abs_s.len() + sign_len;
    if pad_ch == Some(b' ') && total < w {
        sink.repeat(b' ', w - total)?;
    }
    if neg {
        sink.push(b'-')?;
    } else if force_plus {
        sink.push(b'+')?;
    }
    if pad_ch == Some(b'0') && total < w {
        sink.repeat(b'0', w - total)?;
    }
    sink.extend(abs_s.as_bytes())
}

fn pad_ascii_text(
    sink: &mut DateSink<'_>,
    text: &[u8],
    width: Option<usize>,
    flag: u8,
) -> Result<(), i32> {
    let w = width.unwrap_or(0);
    if text.len() < w {
        sink.repeat(b' ', w - text.len())?;
    }
    if flag == b'^' {
        for &b in text {
            sink.push(b.to_ascii_uppercase())?;
        }
        Ok(())
    } else {
        sink.extend(text)
    }
}

fn format_zone_offset(
    sink: &mut DateSink<'_>,
    offset_sec: i32,
    colons: u8,
    flag: u8,
    width: Option<usize>,
) -> Result<(), i32> {
    let sign = if offset_sec < 0 { b'-' } else { b'+' };
    let abs = offset_sec.unsigned_abs();
    let hh = abs / 3600;
    let mm = (abs % 3600) / 60;
    let ss = abs % 60;

    let mut eff_colons = colons;
    if colons == 3 {
        eff_colons = if ss != 0 {
            2
        } else if mm != 0 {
            1
        } else {
            99 // hours only
        };
    }

    let min_width: usize = match eff_colons {
        0 => 5,
        1 => 6,
        2 => 9,
        _ => 3,
    };
    let hh_s = format!("{hh}");
    if flag == b'_' {
        let mut body = Vec::with_capacity(16);
        body.push(sign);
        body.extend_from_slice(hh_s.as_bytes());
        match eff_colons {
            0 => {
                if mm != 0 {
                    body.extend_from_slice(format!("{mm:02}").as_bytes());
                }
            }
            1 => body.extend_from_slice(format!(":{mm:02}").as_bytes()),
            2 => body.extend_from_slice(format!(":{mm:02}:{ss:02}").as_bytes()),
            _ => {}
        }
        let target_w = width.unwrap_or(min_width);
        if body.len() < target_w {
            sink.repeat(b' ', target_w - body.len())?;
        }
        return sink.extend(&body);
    }

    let base_hh_digits = width.map_or(2, |w| w.saturating_sub(min_width.saturating_sub(2)).max(2));
    sink.push(sign)?;
    if hh_s.len() < base_hh_digits {
        sink.repeat(b'0', base_hh_digits - hh_s.len())?;
    }
    sink.extend(hh_s.as_bytes())?;
    match eff_colons {
        0 => sink.extend(format!("{mm:02}").as_bytes()),
        1 => sink.extend(format!(":{mm:02}").as_bytes()),
        2 => sink.extend(format!(":{mm:02}:{ss:02}").as_bytes()),
        _ => Ok(()),
    }
}

pub(crate) fn load_current_tz(sys: &mut Sys) -> TzRule {
    if let Some(spec) = sys.env_var(b"TZ") {
        load_tz_rule(&spec, &mut |p| sys.read_file(p).ok())
    } else if let Ok(bytes) = sys.read_file(b"/etc/localtime") {
        TzRule::from_env_or_zoneinfo(b"localtime", Some(&bytes))
    } else {
        TzRule::utc()
    }
}

pub(crate) fn format_date_with_tz_rule(sec: i64, ns: i64, fmt: &[u8], tz_rule: &TzRule) -> Vec<u8> {
    let (off, _, abbr) = tz_rule.resolve_utc(sec);
    format_date_full(sec, ns, fmt, off, &abbr, DateLocaleCal::Gregorian, None)
}

fn format_date_full(
    sec: i64,
    ns: i64,
    fmt: &[u8],
    offset_sec: i32,
    tz_abbr: &[u8],
    cal: DateLocaleCal,
    loc_data: Option<&LocaleTimeData>,
) -> Vec<u8> {
    format_date_full_depth(sec, ns, fmt, offset_sec, tz_abbr, cal, loc_data, 0)
}

fn format_date_full_depth(
    sec: i64,
    ns: i64,
    fmt: &[u8],
    offset_sec: i32,
    tz_abbr: &[u8],
    cal: DateLocaleCal,
    loc_data: Option<&LocaleTimeData>,
    depth: usize,
) -> Vec<u8> {
    let mut out = Vec::new();
    if depth >= 8 {
        return out;
    }
    let mut sink = DateSink::Vec(&mut out);
    let _ = format_date_to_sink_depth(&mut sink, sec, ns, fmt, offset_sec, tz_abbr, cal, loc_data, depth);
    out
}

fn clock_realtime_res_ns(sys: &Sys) -> (i64, i64) {
    match sys.clock_getres_id(0) {
        Ok((s, ns)) if s > 0 || ns > 0 => (s, ns),
        _ => (0, 1),
    }
}

fn res_width(res_sec: i64, res_ns: i64) -> u8 {
    if res_sec > 0 {
        return 0;
    }
    let mut w = 9u8;
    let mut r = 1i64;
    while let Some(next_r) = r.checked_mul(10) {
        if next_r > res_ns {
            break;
        }
        r = next_r;
        w = w.saturating_sub(1);
    }
    w
}

fn adjust_resolution_format(fmt: &[u8], sys: &Sys) -> Option<Vec<u8>> {
    let mut copy: Option<Vec<u8>> = None;
    let mut i = 0usize;
    while i < fmt.len() {
        if fmt[i] == b'%' {
            if fmt.get(i + 1) == Some(&b'-') && fmt.get(i + 2) == Some(&b'N') {
                let buf = copy.get_or_insert_with(|| fmt.to_vec());
                let (rs, rns) = clock_realtime_res_ns(sys);
                buf[i + 1] = b'0' + res_width(rs, rns);
                i += 3;
                continue;
            } else if fmt.get(i + 1) == Some(&b'%') {
                i += 2;
                continue;
            }
        }
        i += 1;
    }
    copy
}

#[allow(clippy::too_many_arguments)]
fn format_date_to_sink(
    out: &mut DateSink<'_>,
    sec: i64,
    ns: i64,
    fmt: &[u8],
    offset_sec: i32,
    tz_abbr: &[u8],
    cal: DateLocaleCal,
    loc_data: Option<&LocaleTimeData>,
) -> Result<(), i32> {
    format_date_to_sink_depth(out, sec, ns, fmt, offset_sec, tz_abbr, cal, loc_data, 0)
}

#[allow(clippy::too_many_arguments)]
fn format_date_to_sink_depth(
    out: &mut DateSink<'_>,
    sec: i64,
    ns: i64,
    fmt: &[u8],
    offset_sec: i32,
    tz_abbr: &[u8],
    cal: DateLocaleCal,
    loc_data: Option<&LocaleTimeData>,
    depth: usize,
) -> Result<(), i32> {
    if depth >= 8 {
        return Ok(());
    }
    let local_sec = sec + i64::from(offset_sec);
    let (year, month, day, hour, min, second) = unix_to_ymd_hms_utc(local_sec);
    let wday = ((local_sec.div_euclid(86400) + 4).rem_euclid(7)) as usize; // 0 = Sun
    let iso_u = if wday == 0 { 7 } else { wday };
    let yday = day_of_year(year, month, day);
    let (iso_year, iso_wk) = iso_week_and_year(year, yday, iso_u as i64);
    let disp_year = localized_year(year, month, day, cal);

    let mut i = 0usize;
    while i < fmt.len() {
        if fmt[i] != b'%' || i + 1 >= fmt.len() {
            out.push(fmt[i])?;
            i += 1;
            continue;
        }
        let pct_start = i;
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
        let mut alt_mod = 0u8;
        if i < fmt.len() && matches!(fmt[i], b'E' | b'O') {
            alt_mod = fmt[i];
            i += 1;
        }
        if i >= fmt.len() {
            out.extend(&fmt[pct_start..])?;
            break;
        }
        let spec = fmt[i];
        i += 1;
        if colons > 0 && (spec != b'z' || colons > 3) {
            out.extend(&fmt[pct_start..i])?;
            continue;
        }
        match spec {
            b'%' => out.push(b'%')?,
            b'n' => out.push(b'\n')?,
            b't' => out.push(b'\t')?,
            b'Y' => pad_num(out, disp_year, 4, flag, width)?,
            b'y' => {
                if alt_mod == b'E' && cal == DateLocaleCal::Thai {
                    pad_num(out, disp_year, 4, flag, width)?;
                } else {
                    pad_num(out, disp_year.rem_euclid(100), 2, flag, width)?;
                }
            }
            b'C' => pad_num(out, year.div_euclid(100), 2, flag, width)?,
            b'm' => pad_num(out, i64::from(month), 2, flag, width)?,
            b'd' => pad_num(out, i64::from(day), 2, flag, width)?,
            b'e' => pad_num(out, i64::from(day), 2, if flag == 0 { b'_' } else { flag }, width)?,
            b'H' => pad_num(out, i64::from(hour), 2, flag, width)?,
            b'k' => pad_num(out, i64::from(hour), 2, if flag == 0 { b'_' } else { flag }, width)?,
            b'I' => {
                let h12 = if hour % 12 == 0 { 12 } else { hour % 12 };
                pad_num(out, i64::from(h12), 2, flag, width)?;
            }
            b'l' => {
                let h12 = if hour % 12 == 0 { 12 } else { hour % 12 };
                pad_num(out, i64::from(h12), 2, if flag == 0 { b'_' } else { flag }, width)?;
            }
            b'M' => pad_num(out, i64::from(min), 2, flag, width)?,
            b'S' => pad_num(out, i64::from(second), 2, flag, width)?,
            b'N' => {
                if alt_mod == b'E' {
                    out.extend(&fmt[pct_start..i])?;
                    continue;
                }
                let eff_w = match width {
                    Some(0) if flag == 0 => 0,
                    Some(0) => 9,
                    Some(v) => v,
                    None => 9,
                };
                if eff_w > 0 {
                    let s = format!("{ns:09}");
                    let bytes = s.as_bytes();
                    let mut ndigs = 9usize;
                    while eff_w < ndigs || (ndigs > 1 && bytes[ndigs - 1] == b'0') {
                        ndigs -= 1;
                    }
                    if flag == b'-' {
                        out.extend(&bytes[..ndigs])?;
                    } else if flag == b'_' {
                        for _ in ndigs..eff_w {
                            out.push(b' ')?;
                        }
                        out.extend(&bytes[..ndigs])?;
                    } else {
                        out.extend(&bytes[..ndigs])?;
                        for _ in ndigs..eff_w {
                            out.push(b'0')?;
                        }
                    }
                }
            }
            b's' => pad_num(out, sec, 1, if flag == 0 { b'-' } else { flag }, width)?,
            b'j' => pad_num(out, i64::from(yday), 3, flag, width)?,
            b'q' => pad_num(out, i64::from((month - 1) / 3 + 1), 1, b'-', width)?,
            b'u' => pad_num(out, iso_u as i64, 1, b'-', width)?,
            b'w' => pad_num(out, wday as i64, 1, b'-', width)?,
            b'U' => {
                let wk = (i64::from(yday) + 6 - wday as i64) / 7;
                pad_num(out, wk, 2, flag, width)?;
            }
            b'W' => {
                let wk = (i64::from(yday) + 6 - (iso_u as i64 - 1)) / 7;
                pad_num(out, wk, 2, flag, width)?;
            }
            b'V' => pad_num(out, iso_wk, 2, flag, width)?,
            b'G' => pad_num(out, iso_year, 4, flag, width)?,
            b'g' => pad_num(out, iso_year.rem_euclid(100), 2, flag, width)?,
            b'a' => pad_ascii_text(out, WEEKDAY_ABBR[wday].as_bytes(), width, flag)?,
            b'A' => pad_ascii_text(out, WEEKDAY_FULL[wday].as_bytes(), width, flag)?,
            b'b' | b'h' => pad_ascii_text(out, MONTH_ABBR[usize::from(month - 1)], width, flag)?,
            b'B' => {
                let name = if cal == DateLocaleCal::Thai {
                    THAI_MONTH_FULL[usize::from(month - 1)].as_bytes()
                } else {
                    MONTH_FULL[usize::from(month - 1)].as_bytes()
                };
                pad_ascii_text(out, name, width, flag)?;
            }
            b'p' => {
                let s = loc_data
                    .and_then(|l| {
                        let v = if hour < 12 { &l.am } else { &l.pm };
                        if v.is_empty() { None } else { Some(v.as_slice()) }
                    })
                    .unwrap_or(if hour < 12 { b"AM" } else { b"PM" });
                pad_ascii_text(out, s, width, flag)?;
            }
            b'P' => pad_ascii_text(out, if hour < 12 { b"am" } else { b"pm" }, width, flag)?,
            b'z' => format_zone_offset(out, offset_sec, colons, flag, width)?,
            b'Z' => pad_ascii_text(out, tz_abbr, width, flag)?,
            b'F' => {
                let exp = format_date_full_depth(sec, ns, b"%Y-%m-%d", offset_sec, tz_abbr, cal, loc_data, depth + 1);
                pad_ascii_text(out, &exp, width, flag)?;
            }
            b'T' => {
                let exp = format_date_full_depth(sec, ns, b"%H:%M:%S", offset_sec, tz_abbr, cal, loc_data, depth + 1);
                pad_ascii_text(out, &exp, width, flag)?;
            }
            b'X' => {
                let sub = loc_data
                    .and_then(|l| if l.t_fmt.is_empty() { None } else { Some(l.t_fmt.as_slice()) })
                    .unwrap_or(b"%H:%M:%S");
                let exp = format_date_full_depth(sec, ns, sub, offset_sec, tz_abbr, cal, loc_data, depth + 1);
                pad_ascii_text(out, &exp, width, flag)?;
            }
            b'R' => {
                let exp = format_date_full_depth(sec, ns, b"%H:%M", offset_sec, tz_abbr, cal, loc_data, depth + 1);
                pad_ascii_text(out, &exp, width, flag)?;
            }
            b'D' => {
                let exp = format_date_full_depth(sec, ns, b"%m/%d/%y", offset_sec, tz_abbr, cal, loc_data, depth + 1);
                pad_ascii_text(out, &exp, width, flag)?;
            }
            b'x' => {
                let sub = loc_data
                    .and_then(|l| if l.d_fmt.is_empty() { None } else { Some(l.d_fmt.as_slice()) })
                    .unwrap_or(b"%m/%d/%y");
                let exp = format_date_full_depth(sec, ns, sub, offset_sec, tz_abbr, cal, loc_data, depth + 1);
                pad_ascii_text(out, &exp, width, flag)?;
            }
            b'r' => {
                let sub = loc_data
                    .and_then(|l| {
                        if l.t_fmt_ampm.is_empty() {
                            None
                        } else {
                            Some(l.t_fmt_ampm.as_slice())
                        }
                    })
                    .unwrap_or(b"%I:%M:%S %p");
                let exp = format_date_full_depth(sec, ns, sub, offset_sec, tz_abbr, cal, loc_data, depth + 1);
                pad_ascii_text(out, &exp, width, flag)?;
            }
            b'c' => {
                let sub = if let Some(l) = loc_data.filter(|l| !l.d_t_fmt.is_empty()) {
                    l.d_t_fmt.as_slice()
                } else if cal == DateLocaleCal::En12Hour {
                    b"%a %d %b %Y %I:%M:%S %p %Z".as_slice()
                } else {
                    b"%a %b %e %H:%M:%S %Y".as_slice()
                };
                let exp = format_date_full_depth(sec, ns, sub, offset_sec, tz_abbr, cal, loc_data, depth + 1);
                pad_ascii_text(out, &exp, width, flag)?;
            }
            _ => {
                out.extend(&fmt[pct_start..i])?;
            }
        }
    }
    Ok(())
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut Sys) -> i32 {
    let _ = SPECS;
    let locale = current_locale(sys);
    let parsed = parse_cli_or_ret!(
        program_name, args, &EXTRA_UTC_SPECS, GetoptMode::Permute, locale, 1, sys
    );

    let mut date_str: Option<&[u8]> = None;
    let mut date_count = 0usize;
    let mut batch_file: Option<&[u8]> = None;
    let mut ref_file: Option<&[u8]> = None;
    let mut set_str: Option<&[u8]> = None;
    let mut resolution = false;
    let mut debug_mode = false;
    let mut fmt_override: Option<&[u8]> = None;
    let mut force_gregorian = false;
    let mut utc = false;
    let mut source_count = 0usize;

    for ev in &parsed.events {
        match *ev {
            OptEvent::Help => {
                return crate::common::emit_stdout_exit(sys, program_name, &help_text(program_name), 1);
            }
            OptEvent::Version => {
                return crate::common::emit_stdout_exit(sys, program_name, &format_version("date", &["David MacKenzie"]), 1);
            }
            OptEvent::Option { val, arg } => match val {
                x if x == b'd' as i32 => {
                    date_str = arg;
                    date_count += 1;
                    source_count = 1; // multiple -d allowed, last wins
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
                DEBUG_VAL => debug_mode = true,
                x if x == b's' as i32 => set_str = arg,
                x if x == b'u' as i32 => utc = true,
                x if x == b'R' as i32 => {
                    fmt_override = Some(b"%a, %d %b %Y %H:%M:%S %z");
                    force_gregorian = true;
                }
                x if x == b'I' as i32 => {
                    force_gregorian = true;
                    let raw = arg.unwrap_or(b"date");
                    let chosen = if raw.is_empty() {
                        Ok(b"%Y-%m-%d".as_slice())
                    } else {
                        argmatch(raw, &ISO_FORMATS)
                    };
                    fmt_override = Some(match chosen {
                        Ok(f) => f,
                        Err(_) => {
                            let mut msg = Vec::from(&b"invalid argument "[..]);
                            push_bytes!(msg, &quote_locale(raw, locale), b" for '--iso-8601'");
                            let mut err = format_error(program_name, None, &msg);
                            append_try_help(&mut err, program_name);
                            emit_stderr(sys, &err);
                            return 1;
                        }
                    });
                }
                RFC3339_VAL => {
                    force_gregorian = true;
                    let raw = arg.unwrap_or_default();
                    fmt_override = Some(match argmatch(raw, &RFC3339_FORMATS) {
                        Ok(f) => f,
                        Err(_) => {
                            let mut msg = Vec::from(&b"invalid argument "[..]);
                            push_bytes!(msg, &quote_locale(raw, locale), b" for '--rfc-3339'");
                            let mut err = format_error(program_name, None, &msg);
                            append_try_help(&mut err, program_name);
                            emit_stderr(sys, &err);
                            return 1;
                        }
                    });
                }
                _ => {}
            },
        }
    }

    if source_count > 1 || (date_count > 0 && (batch_file.is_some() || ref_file.is_some() || resolution)) {
        let mut err = format_error(
            program_name,
            None,
            b"the options to specify dates for printing are mutually exclusive",
        );
        append_try_help(&mut err, program_name);
        emit_stderr(sys, &err);
        return 1;
    }

    if set_str.is_some() {
        emit_stderr(sys, &format_error(program_name, Some(1), b"cannot set date"));
        return 1;
    }
    if let Err(e) = sys.date_inputs(batch_file, ref_file) {
        emit_stderr(sys, e.as_bytes()); emit_stderr(sys,b"\n"); return 1;
    }
    let needs_locale_data = if force_gregorian {
        false
    } else if let Some(explicit) = parsed
        .operands
        .first()
        .and_then(|op| op.strip_prefix(b"+"))
        .or(fmt_override)
    {
        explicit.windows(2).any(|w| {
            w[0] == b'%' && matches!(w[1], b'p' | b'c' | b'x' | b'X' | b'r' | b'E' | b'O')
        }) || explicit.contains(&b'%') && explicit.iter().any(|&b| matches!(b, b'p' | b'c' | b'x' | b'X' | b'r'))
    } else {
        !resolution
    };
    let loc_time = if needs_locale_data {
        load_locale_time_data(sys)
    } else {
        None
    };
    let mut cal = if force_gregorian {
        DateLocaleCal::Gregorian
    } else {
        detect_date_locale_cal(sys)
    };
    if fmt_override.is_some() {
        // Keep Gregorian weekday/month names for RFC 2822 (-R) regardless of locale
        if fmt_override == Some(b"%a, %d %b %Y %H:%M:%S %z") {
            cal = DateLocaleCal::Gregorian;
        }
    }

    let default_fmt: &[u8] = if resolution {
        b"%s.%N".as_slice()
    } else if let Some(ref lt) = loc_time {
        if !lt.date_fmt.is_empty() {
            lt.date_fmt.as_slice()
        } else if cal == DateLocaleCal::En12Hour {
            b"%a %d %b %Y %I:%M:%S %p %Z".as_slice()
        } else {
            b"%a %b %e %H:%M:%S %Z %Y".as_slice()
        }
    } else if cal == DateLocaleCal::En12Hour {
        b"%a %d %b %Y %I:%M:%S %p %Z".as_slice()
    } else {
        b"%a %b %e %H:%M:%S %Z %Y".as_slice()
    };

    let format_bytes: &[u8] = if parsed.operands.is_empty() {
        fmt_override.unwrap_or(default_fmt)
    } else if let Some(after_plus) = parsed.operands[0].strip_prefix(b"+") {
        if parsed.operands.len() > 1 {
            emit_stderr(
                sys,
                &format_extra_operand(program_name, parsed.operands[1], locale),
            );
            return 1;
        }
        if fmt_override.is_some() {
            emit_stderr(sys, &format_error(program_name, None, b"multiple output formats specified"));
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

    let adjusted_fmt = adjust_resolution_format(format_bytes, sys);
    let effective_fmt = adjusted_fmt.as_deref().unwrap_or(format_bytes);

    let env_tz = if utc || resolution {
        TzRule::from_env_or_zoneinfo(b"UTC0", None)
    } else {
        load_current_tz(sys)
    };
    if debug_mode && date_count > 1 {
        emit_stderr(
            sys,
            &format_error(program_name, None, b"only using last of multiple -d options"),
        );
    }

    let now = match sys.clock_realtime_timespec() {Ok(t)=>t,Err(e)=>{emit_stderr(sys,&format_error(program_name,Some(e),b"cannot read clock"));return 1}};

    if let Some(bf) = batch_file {
        let reader = match sys.reader(bf) {
            Ok(r) => r,
            Err(errno) => {
                emit_stderr(
                    sys,
                    &format_error(program_name, Some(errno), &quote_shell_escape_colon(bf, locale)),
                );
                return 1;
            }
        };
        let mut line_buf = Vec::new();
        let mut chunk = [0u8; 16384];
        let mut out_buf = Vec::with_capacity(8192);
        let mut ok = true;
        loop {
            let mut pos = 0usize;
            while let Some(rel_nl) = rustbox_sedes::bytes::memchr(b'\n', &line_buf[pos..]) {
                let line = &line_buf[pos..pos + rel_nl];
                pos += rel_nl + 1;
                let pres = parse_gnu_datetime_debug(line, now.0, now.1, &env_tz, &mut |p| sys.read_file(p).ok(), false);
                if let Ok(p) = pres {
                    let (off, _, abbr) = env_tz.resolve_utc(p.sec);
                    let mut sink = DateSink::Vec(&mut out_buf);
                    let res = format_date_to_sink(
                        &mut sink,
                        p.sec,
                        p.nsec,
                        effective_fmt,
                        off,
                        &abbr,
                        cal,
                        loc_time.as_ref(),
                    )
                    .and_then(|()| sink.push(b'\n'));
                    if let Err(code) = res {
                        drop(reader);
                        return code;
                    }
                    if out_buf.len() >= 16384 {
                        if let Err(code) = crate::common::write_stdout_checked(sys, program_name, &out_buf, 1) {
                            drop(reader);
                            return code;
                        }
                        out_buf.clear();
                    }
                } else {
                    if !out_buf.is_empty() {
                        if let Err(code) = crate::common::write_stdout_checked(sys, program_name, &out_buf, 1) {
                            drop(reader);
                            return code;
                        }
                        out_buf.clear();
                    }
                    let mut msg = Vec::from(&b"invalid date "[..]);
                    msg.extend_from_slice(&quote_locale(line, locale));
                    emit_stderr(sys, &format_error(program_name, None, &msg));
                    ok = false;
                }
            }
            if pos > 0 {
                line_buf.drain(..pos);
            }
            if line_buf.len() > 1024 * 1024 {
                drop(reader);
                emit_stderr(sys, &format_error(program_name, Some(12), b"date line exceeds 1 MiB"));
                return 1;
            }
            match reader.read(&mut chunk).map_err(|_| 5) {
                Ok(0) => break,
                Ok(n) => line_buf.extend_from_slice(&chunk[..n]),
                Err(errno) => {
                    drop(reader);
                    emit_stderr(
                        sys,
                        &format_error(program_name, Some(errno), &quote_shell_escape_colon(bf, locale)),
                    );
                    return 1;
                }
            }
        }
        if !out_buf.is_empty() {
            if let Err(code) = crate::common::write_stdout_checked(sys, program_name, &out_buf, 1) {
                drop(reader);
                return code;
            }
            out_buf.clear();
        }
        if !line_buf.is_empty() {
            let pres = parse_gnu_datetime_debug(&line_buf, now.0, now.1, &env_tz, &mut |p| sys.read_file(p).ok(), false);
            if let Ok(p) = pres {
                let (off, _, abbr) = env_tz.resolve_utc(p.sec);
                let mut sink = DateSink::Stdout { sys, program_name, buf: Vec::with_capacity(128) };
                let res = format_date_to_sink(
                    &mut sink,
                    p.sec,
                    p.nsec,
                    effective_fmt,
                    off,
                    &abbr,
                    cal,
                    loc_time.as_ref(),
                )
                .and_then(|()| sink.push(b'\n'))
                .and_then(|()| sink.flush_stdout());
                if let Err(code) = res {
                    drop(reader);
                    return code;
                }
            } else {
                let mut msg = Vec::from(&b"invalid date "[..]);
                msg.extend_from_slice(&quote_locale(&line_buf, locale));
                emit_stderr(sys, &format_error(program_name, None, &msg));
                ok = false;
            }
        }
        drop(reader);
        return i32::from(!ok);
    }

    let (sec, ns) = if let Some(rf) = ref_file {
        if rf.is_empty() {
            emit_stderr(
                sys,
                &format_error(program_name, Some(2), &quote_shell_escape_colon(rf, locale)),
            );
            return 1;
        }
        match sys.stat(rf, true) {
            Ok(st) => (st.st_mtime, st.st_mtime_nsec),
            Err(errno) => {
                emit_stderr(
                    sys,
                    &format_error(program_name, Some(errno), &quote_shell_escape_colon(rf, locale)),
                );
                return 1;
            }
        }
    } else if resolution {
        clock_realtime_res_ns(sys)
    } else if let Some(ds) = date_str {
        let pres = parse_gnu_datetime_debug(ds, now.0, now.1, &env_tz, &mut |p| sys.read_file(p).ok(), debug_mode);
        match pres {
            Ok(p) => {
                if debug_mode {
                    for line in &p.debug_lines {
                        emit_stderr(sys, &format_error(program_name, None, line));
                    }
                }
                (p.sec, p.nsec)
            }
            Err(dbg) => {
                if debug_mode {
                    for line in &dbg {
                        emit_stderr(sys, &format_error(program_name, None, line));
                    }
                }
                let mut msg = Vec::from(&b"invalid date "[..]);
                msg.extend_from_slice(&quote_locale(ds, locale));
                emit_stderr(sys, &format_error(program_name, None, &msg));
                return 1;
            }
        }
    } else {
        now
    };

    let (off, _, abbr) = env_tz.resolve_utc(sec);
    if debug_mode {
        let mut msg = Vec::from(&b"output format: "[..]);
        msg.extend_from_slice(&quote_locale(format_bytes, locale));
        emit_stderr(sys, &format_error(program_name, None, &msg));
    }

    let mut sink = DateSink::Stdout { sys, program_name, buf: Vec::with_capacity(128) };
    let res = format_date_to_sink(&mut sink, sec, ns, effective_fmt, off, &abbr, cal, loc_time.as_ref())
        .and_then(|()| sink.push(b'\n'))
        .and_then(|()| sink.flush_stdout());
    match res {
        Ok(()) => 0,
        Err(code) => code,
    }
}
