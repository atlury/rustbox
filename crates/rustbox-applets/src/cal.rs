// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    cal_center_lead, cal_center_trail, format_ul_version, parse_ul_s32_or_err,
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum Reform {
    Y1752,
    Gregorian,
    Julian,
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
    let julian = match reform {
        Reform::Julian => true,
        Reform::Gregorian => false,
        Reform::Y1752 => year <= 1752,
    };
    if julian {
        year % 4 == 0
    } else {
        year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
    }
}

fn days_in_month_raw(month: i32, year: i32, reform: Reform) -> i32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year, reform) {
                29
            } else {
                28
            }
        }
        _ => 30,
    }
}

fn date_uses_julian(year: i32, month: i32, day: i32, reform: Reform) -> bool {
    match reform {
        Reform::Julian => true,
        Reform::Gregorian => false,
        Reform::Y1752 => (year, month, day) <= (1752, 9, 2),
    }
}

/// Returns day of week with 0=Sunday .. 6=Saturday.
fn day_of_week_sun0(year: i32, month: i32, day: i32, reform: Reform) -> i32 {
    let a = (14 - month) / 12;
    let y = year + 4800 - a;
    let m = month + 12 * a - 3;
    let jdn = if date_uses_julian(year, month, day, reform) {
        day + (153 * m + 2) / 5 + 365 * y + y / 4 - 32083
    } else {
        day + (153 * m + 2) / 5 + 365 * y + y / 4 - y / 100 + y / 400 - 32045
    };
    (jdn + 1).rem_euclid(7)
}

fn day_of_year(year: i32, month: i32, day: i32, reform: Reform) -> i32 {
    let mut total = day;
    for m in 1..month {
        total += days_in_month_raw(m, year, reform);
    }
    if reform == Reform::Y1752 && year == 1752 && (month > 9 || (month == 9 && day >= 14)) {
        total -= 11;
    }
    total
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

struct MonthGrid {
    header: String,
    day_head: String,
    weeks: [String; 6],
}

fn build_month_grid(
    year: i32,
    month: i32,
    julian: bool,
    monday_first: bool,
    reform: Reform,
    include_year_in_header: bool,
) -> MonthGrid {
    let week_width = if julian { 27 } else { 20 };
    let header_text = if include_year_in_header {
        format!("{} {}", MONTHS_FULL[(month - 1) as usize], year)
    } else {
        String::from(MONTHS_FULL[(month - 1) as usize])
    };
    let mut header = String::with_capacity(week_width);
    center_into(&mut header, &header_text, week_width);

    let day_head = match (julian, monday_first) {
        (false, false) => String::from("Su Mo Tu We Th Fr Sa"),
        (false, true) => String::from("Mo Tu We Th Fr Sa Su"),
        (true, false) => String::from("Sun Mon Tue Wed Thu Fri Sat"),
        (true, true) => String::from("Mon Tue Wed Thu Fri Sat Sun"),
    };

    let mut cells: [Option<i32>; 42] = [None; 42];
    let first_sun0 = day_of_week_sun0(year, month, 1, reform);
    let mut col = if monday_first {
        (first_sun0 + 6) % 7
    } else {
        first_sun0
    } as usize;
    let max_day = days_in_month_raw(month, year, reform);
    for d in 1..=max_day {
        if reform == Reform::Y1752 && year == 1752 && month == 9 && (3..=13).contains(&d) {
            continue;
        }
        if col < 42 {
            cells[col] = Some(if julian {
                day_of_year(year, month, d, reform)
            } else {
                d
            });
            col += 1;
        }
    }

    let mut weeks: [String; 6] = core::array::from_fn(|row| {
        let mut line = String::with_capacity(week_width);
        let cw = if julian { 3 } else { 2 };
        for c in 0..7 {
            if c > 0 {
                line.push(' ');
            }
            match cells[row * 7 + c] {
                Some(v) => {
                    let s = format!("{v:>width$}", width = cw);
                    line.push_str(&s);
                }
                None => {
                    for _ in 0..cw {
                        line.push(' ');
                    }
                }
            }
        }
        line
    });
    // Note: trailing spaces after last printed day on populated lines vs empty lines?
    // Check upstream cal output `[21..25]`:
    // Lines that HAVE trailing empty cells on a non-empty last row or empty row:
    // Actually look at `[21]` row 0: `b'                   1\n'` (no trailing space because col 6 is filled),
    // row 5: `b'30 31               \n'` (20 chars total, padded to week_width!).
    // Look at `[22]` row 5: `b'                    \n'` (20 spaces!).
    // Look at `[24]` row 0: `b'       1  2 14 15 16\n'` (20 chars), row 2: `b'                    \n'`!
    // wait: in `[25]` June 2025:
    // row 0: ` 1  2  3  4  5  6  7` (last cell filled) + 2 gutter + July `       1  2  3  4  5` -> July `5` is at col 6, wait why did line end after `5`? Wait let's check `[25]` row 0:
    // `' 1  2  3  4  5  6  7         1  2  3  4  5                  1  2\n'`
    // Notice July col 0 was Sun=empty, wait July 1, 2025 is Tue (col 2)!
    // August 1, 2025 is Fri (col 5): `'               1  2\n'` (5*3=15 spaces + ` 1  2` = 20 chars!).
    // Row 4: `'29 30                 27 28 29 30 31        24 25 26 27 28 29 30\n'` (July padded to 20 chars!).
    // Row 5: `'                                            31                  \n'` (June 20 + 2 + July 20 + 2 = 44 spaces + `'31                  '` 20 chars = 64 chars!).
    let _ = &mut weeks;
    MonthGrid { header, day_head, weeks }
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
    let mut whole_year = false;
    let mut twelve_months = false;
    let mut columns_opt: Option<usize> = None;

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
                        emit_stderr(sys, b"cal: invalid reform value\n");
                        return 1;
                    }
                };
            }
            OptEvent::Option { val: 257, .. } => {
                reform = Reform::Gregorian;
            }
            OptEvent::Option { val: 121, .. } => whole_year = true,
            OptEvent::Option { val: 89, .. } => twelve_months = true,
            OptEvent::Option { val: 99, arg: Some(a) } => {
                match parse_ul_s32_or_err(program_name, a, b"invalid columns argument") {
                    Ok(v) if v >= 1 => columns_opt = Some(v as usize),
                    Ok(_) => {
                        emit_stderr(sys, b"cal: illegal columns value\n");
                        return 1;
                    }
                    Err(e) => {
                        emit_stderr(sys, &e);
                        return 1;
                    }
                }
            }
            _ => {}
        }
    }

    let now_sec = sys.clock_realtime_sec().unwrap_or(0);
    let (now_year, now_mon, _now_day, _, _, _, _) = utc_parts_from_unix(now_sec);
    let mut year = now_year as i32;
    let mut month = now_mon as i32;

    match parsed.operands.as_slice() {
        [] => {}
        [op1] => {
            if let Some(m) = parse_month_name(op1) {
                month = m;
            } else {
                match parse_ul_s32_or_err(program_name, op1, b"illegal year value") {
                    Ok(y) if (1..=9999).contains(&y) => {
                        year = y;
                        if num_months.is_none() && !twelve_months {
                            whole_year = true;
                        }
                    }
                    _ => {
                        emit_stderr(sys, b"cal: illegal year value\n");
                        return 1;
                    }
                }
            }
        }
        [op1, op2] => {
            month = if let Some(m) = parse_month_name(op1) {
                m
            } else {
                match parse_ul_s32_or_err(program_name, op1, b"illegal month value") {
                    Ok(m) if (1..=12).contains(&m) => m,
                    _ => {
                        emit_stderr(sys, b"cal: illegal month value: use 1-12\n");
                        return 1;
                    }
                }
            };
            year = match parse_ul_s32_or_err(program_name, op2, b"illegal year value") {
                Ok(y) if (1..=9999).contains(&y) => y,
                _ => {
                    emit_stderr(sys, b"cal: illegal year value: use 1-9999\n");
                    return 1;
                }
            };
        }
        [_op1, op2, op3, ..] => {
            month = if let Some(m) = parse_month_name(op2) {
                m
            } else {
                match parse_ul_s32_or_err(program_name, op2, b"illegal month value") {
                    Ok(m) if (1..=12).contains(&m) => m,
                    _ => {
                        emit_stderr(sys, b"cal: illegal month value: use 1-12\n");
                        return 1;
                    }
                }
            };
            year = match parse_ul_s32_or_err(program_name, op3, b"illegal year value") {
                Ok(y) if (1..=9999).contains(&y) => y,
                _ => {
                    emit_stderr(sys, b"cal: illegal year value: use 1-9999\n");
                    return 1;
                }
            };
        }
    }

    let total_months = if whole_year {
        month = 1;
        12usize
    } else if twelve_months {
        12usize
    } else {
        num_months.unwrap_or(1) as usize
    };

    if span_months && total_months > 1 && !whole_year {
        let back = (total_months as i32) / 2;
        let mut ym = year * 12 + (month - 1) - back;
        if ym < 12 {
            ym = 12;
        }
        year = ym / 12;
        month = (ym % 12) + 1;
    }

    let cols_per_row = columns_opt.unwrap_or_else(|| if total_months == 1 { 1 } else { 3 }).max(1);
    let week_width = if julian { 27 } else { 20 };

    let mut grids = Vec::with_capacity(total_months);
    let mut cur_y = year;
    let mut cur_m = month;
    for _ in 0..total_months {
        grids.push(build_month_grid(
            cur_y,
            cur_m,
            julian,
            monday_first,
            reform,
            !whole_year,
        ));
        cur_m += 1;
        if cur_m > 12 {
            cur_m = 1;
            cur_y += 1;
        }
    }

    let mut out = String::new();
    if whole_year {
        let row_cols = cols_per_row.min(total_months);
        let row_width = row_cols * week_width + (row_cols.saturating_sub(1)) * 2;
        let ystr = format!("{year}");
        center_into(&mut out, &ystr, row_width);
        out.push_str("\n\n");
    }

    for row_start in (0..grids.len()).step_by(cols_per_row) {
        if row_start > 0 {
            out.push('\n');
        }
        let chunk = &grids[row_start..(row_start + cols_per_row).min(grids.len())];
        for (i, g) in chunk.iter().enumerate() {
            if i > 0 {
                out.push_str("  ");
            }
            out.push_str(&g.header);
        }
        out.push('\n');
        for (i, g) in chunk.iter().enumerate() {
            if i > 0 {
                out.push_str("  ");
            }
            out.push_str(&g.day_head);
        }
        out.push('\n');
        for w in 0..6 {
            for (i, g) in chunk.iter().enumerate() {
                if i > 0 {
                    out.push_str("  ");
                }
                out.push_str(&g.weeks[w]);
            }
            out.push('\n');
        }
    }

    match write_stdout_checked(sys, program_name, out.as_bytes(), 1) {
        Ok(()) => 0,
        Err(c) => c,
    }
}
