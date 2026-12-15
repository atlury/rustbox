// SPDX-License-Identifier: GPL-3.0-or-later

/// POSIX timestamp parsing and UTC epoch conversion matching GNU `lib/posixtm.c`.

pub fn is_leap_year(y: i64) -> bool {
    y % 4 == 0 && (y % 100 != 0 || y % 400 == 0)
}

/// Gregorian month length, or zero outside January through December.
pub fn days_in_month(y: i64, m: i64) -> i64 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(y) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Convert civil `(year, month 1..=12, day 1..=31)` to days since `1970-01-01`
/// using Howard Hinnant's algorithm.
pub fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = y - if m <= 2 { 1 } else { 0 };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Convert days since `1970-01-01` to UTC `(year, month 1..=12, day 1..=31)`.
pub fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    (y + if m <= 2 { 1 } else { 0 }, m, d)
}

pub fn utc_year_from_epoch(sec: i64) -> i64 {
    civil_from_days(sec.div_euclid(86_400)).0
}

fn civil_to_epoch(y: i64, m: i64, d: i64, hh: i64, mm: i64, ss: i64) -> Option<i64> {
    if !(1..=12).contains(&m) || d < 1 || d > days_in_month(y, m) {
        return None;
    }
    if !(0..=23).contains(&hh) || !(0..=59).contains(&mm) || !(0..=60).contains(&ss) {
        return None;
    }
    let leap_extra = if ss == 60 { 1i64 } else { 0i64 };
    let adj_sec = if ss == 60 { 59 } else { ss };
    let days = days_from_civil(y, m, d);
    days.checked_mul(86_400)?
        .checked_add(hh * 3600 + mm * 60 + adj_sec + leap_extra)
}

/// Parse GNU `touch -t [[CC]YY]MMDDhhmm[.ss]` or obsolete `MMDDhhmm[YY]`.
pub fn parse_posixtime(
    s: &[u8],
    current_year: i64,
    trailing_year: bool,
    pre_2000: bool,
    allow_century: bool,
    allow_seconds: bool,
) -> Option<i64> {
    let (main_part, ss) = if allow_seconds {
        if let Some(dot_pos) = s.iter().position(|&b| b == b'.') {
            let tail = &s[dot_pos + 1..];
            if tail.len() != 2 || !tail[0].is_ascii_digit() || !tail[1].is_ascii_digit() {
                return None;
            }
            let sec = i64::from(tail[0] - b'0') * 10 + i64::from(tail[1] - b'0');
            (&s[..dot_pos], sec)
        } else {
            (s, 0)
        }
    } else {
        (s, 0)
    };

    if main_part.len() < 8 || main_part.len() > 12 || main_part.len() % 2 != 0 {
        return None;
    }
    if !main_part.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }

    let pairs_len = main_part.len() / 2;
    let mut pairs = [0i64; 6];
    let mut i = 0;
    while i < pairs_len {
        pairs[i] = i64::from(main_part[2 * i] - b'0') * 10 + i64::from(main_part[2 * i + 1] - b'0');
        i += 1;
    }

    let mut idx = 0usize;
    let year_pairs = pairs_len - 4;
    let year: i64;
    if !trailing_year {
        year = resolve_year(&pairs[..year_pairs], current_year, allow_century, pre_2000)?;
        idx += year_pairs;
    } else {
        year = 0;
    }

    let mon = pairs[idx];
    let day = pairs[idx + 1];
    let hour = pairs[idx + 2];
    let min = pairs[idx + 3];
    idx += 4;

    let final_year = if trailing_year {
        resolve_year(&pairs[idx..pairs_len], current_year, allow_century, pre_2000)?
    } else {
        year
    };

    civil_to_epoch(final_year, mon, day, hour, min, ss)
}

fn resolve_year(
    digit_pairs: &[i64],
    current_year: i64,
    allow_century: bool,
    pre_2000: bool,
) -> Option<i64> {
    match digit_pairs.len() {
        0 => Some(current_year),
        1 => {
            let yy = digit_pairs[0];
            if yy <= 68 {
                if pre_2000 {
                    return None;
                }
                Some(2000 + yy)
            } else {
                Some(1900 + yy)
            }
        }
        2 => {
            if !allow_century {
                return None;
            }
            Some(digit_pairs[0] * 100 + digit_pairs[1])
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_posix_touch_timestamps() {
        assert_eq!(
            parse_posixtime(b"200001020304.05", 2026, false, false, true, true),
            Some(946_782_245)
        );
        assert_eq!(utc_year_from_epoch(946_782_245), 2000);
        assert_eq!(
            parse_posixtime(b"9902290000", 2026, false, false, true, true),
            None
        );
    }
}
