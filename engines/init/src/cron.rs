//! Compact 20-byte five-field UTC cron schedule with O(1) bitmask matching and bit-scan next wakeup.

const DOM_STAR: u8 = 1;
const DOW_STAR: u8 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CronMask {
    min: u64,
    hour: u32,
    dom: u32,
    mon: u16,
    dow: u8,
    flags: u8,
}

fn parse_num(s: &[u8]) -> Option<u8> {
    if s.is_empty() {
        return None;
    }
    let mut acc = 0u16;
    for &b in s {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc.saturating_mul(10).saturating_add(u16::from(b - b'0'));
    }
    u8::try_from(acc).ok()
}

fn split_once(s: &[u8], sep: u8) -> Option<(&[u8], &[u8])> {
    let pos = s.iter().position(|&b| b == sep)?;
    Some((&s[..pos], &s[pos + 1..]))
}

fn parse_field(field: &[u8], min: u8, max: u8) -> Result<(u64, bool), ()> {
    if field.is_empty() || field.len() > 128 {
        return Err(());
    }
    if field == b"*" {
        let mut mask = 0u64;
        for v in min..=max {
            mask |= 1u64 << v;
        }
        return Ok((mask, true));
    }
    let mut mask = 0u64;
    for part in field.split(|&b| b == b',') {
        if part.is_empty() {
            return Err(());
        }
        if let Some((range_part, step_part)) = split_once(part, b'/') {
            if step_part.contains(&b'/') {
                return Err(());
            }
            let step = parse_num(step_part).ok_or(())?;
            if step == 0 {
                return Err(());
            }
            let (start, end) = if range_part == b"*" {
                (min, max)
            } else if let Some((a, b)) = split_once(range_part, b'-') {
                if b.contains(&b'-') {
                    return Err(());
                }
                let (s, e) = (parse_num(a).ok_or(())?, parse_num(b).ok_or(())?);
                if s < min || e > max || s > e {
                    return Err(());
                }
                (s, e)
            } else {
                return Err(());
            };
            let mut v = start;
            loop {
                mask |= 1u64 << v;
                match v.checked_add(step) {
                    Some(nv) if nv <= end => v = nv,
                    _ => break,
                }
            }
        } else if let Some((a, b)) = split_once(part, b'-') {
            if b.contains(&b'-') {
                return Err(());
            }
            let (s, e) = (parse_num(a).ok_or(())?, parse_num(b).ok_or(())?);
            if s < min || e > max || s > e {
                return Err(());
            }
            for v in s..=e {
                mask |= 1u64 << v;
            }
        } else {
            let v = parse_num(part).ok_or(())?;
            if v < min || v > max {
                return Err(());
            }
            mask |= 1u64 << v;
        }
    }
    if mask == 0 {
        return Err(());
    }
    Ok((mask, false))
}

#[inline]
const fn days_in_month(year: i32, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

#[inline]
const fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = y - if m <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[inline]
const fn civil_from_days(z: i64) -> (i64, u8, u8) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    (y + if m <= 2 { 1 } else { 0 }, m as u8, d as u8)
}

impl CronMask {
    pub fn parse_five_fields(fields: [&str; 5]) -> Result<Self, ()> {
        let (min, _) = parse_field(fields[0].as_bytes(), 0, 59)?;
        let (hour, _) = parse_field(fields[1].as_bytes(), 0, 23)?;
        let (dom, dom_star) = parse_field(fields[2].as_bytes(), 1, 31)?;
        let (mon, _) = parse_field(fields[3].as_bytes(), 1, 12)?;
        let (dow_raw, dow_star) = parse_field(fields[4].as_bytes(), 0, 7)?;
        let dow = ((dow_raw & 0x7f) | ((dow_raw >> 7) & 1)) as u8;
        let flags = (if dom_star { DOM_STAR } else { 0 }) | (if dow_star { DOW_STAR } else { 0 });
        Ok(Self {
            min,
            hour: hour as u32,
            dom: dom as u32,
            mon: mon as u16,
            dow,
            flags,
        })
    }

    #[inline]
    fn day_ok(&self, day: u8, dow: u8) -> bool {
        let dom_ok = (self.dom >> day) & 1 != 0;
        let dow_ok = (self.dow >> dow) & 1 != 0;
        if self.flags != 0 {
            dom_ok && dow_ok
        } else {
            dom_ok || dow_ok
        }
    }

    pub fn matches(&self, year: i32, month: u8, day: u8, hour: u8, minute: u8, dow: u8) -> bool {
        if !(1..=12).contains(&month)
            || day == 0
            || day > days_in_month(year, month)
            || hour > 23
            || minute > 59
            || dow > 6
        {
            return false;
        }
        (self.min >> minute) & 1 != 0
            && (self.hour >> hour) & 1 != 0
            && (self.mon >> month) & 1 != 0
            && self.day_ok(day, dow)
    }

    /// Exact Unix timestamp (seconds) of the next matching minute strictly after `unix_sec`.
    pub fn next_after(&self, unix_sec: u64) -> Option<u64> {
        let start_min = unix_sec.checked_div(60)?.checked_add(1)?;
        let (mut y, mut m, mut d) = civil_from_days((start_min / 1440) as i64);
        let mut h = ((start_min % 1440) / 60) as u8;
        let mut min = (start_min % 60) as u8;
        let y_limit = y.checked_add(8)?;

        while y <= y_limit && y <= i64::from(i32::MAX) {
            let mon_rem = self.mon >> m;
            if mon_rem == 0 {
                y += 1;
                m = 1;
                d = 1;
                h = 0;
                min = 0;
                continue;
            }
            let dm = mon_rem.trailing_zeros() as u8;
            if dm > 0 {
                m += dm;
                d = 1;
                h = 0;
                min = 0;
            }

            let dim = days_in_month(y as i32, m);
            let base_days = days_from_civil(y, i64::from(m), i64::from(d));
            let base_dow = (base_days + 4).rem_euclid(7) as u8;
            let mut found_day = None;
            if d <= dim {
                for cand in d..=dim {
                    let dow = (base_dow + (cand - d)) % 7;
                    if self.day_ok(cand, dow) {
                        found_day = Some(cand);
                        break;
                    }
                }
            }
            let Some(nd) = found_day else {
                if m == 12 {
                    y += 1;
                    m = 1;
                } else {
                    m += 1;
                }
                d = 1;
                h = 0;
                min = 0;
                continue;
            };
            if nd > d {
                d = nd;
                h = 0;
                min = 0;
            }

            let hr_rem = self.hour >> h;
            if hr_rem == 0 {
                d += 1;
                h = 0;
                min = 0;
                continue;
            }
            let dh = hr_rem.trailing_zeros() as u8;
            if dh > 0 {
                h += dh;
                min = 0;
            }

            let min_rem = self.min >> min;
            if min_rem == 0 {
                h += 1;
                min = 0;
                if h > 23 {
                    h = 0;
                    d += 1;
                }
                continue;
            }
            min += min_rem.trailing_zeros() as u8;

            let days = days_from_civil(y, i64::from(m), i64::from(d));
            if days < 0 {
                return None;
            }
            return Some((days as u64) * 86_400 + u64::from(h) * 3_600 + u64::from(min) * 60);
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn size_and_basic_parse() {
        assert_eq!(core::mem::size_of::<CronMask>(), 24);
        let c = CronMask::parse_five_fields(["*/15", "01", "01,15", "01", "01-05"]).unwrap();
        // 2026-01-15 is Thursday (dow=4) -> matches dom=15 AND dow=4
        assert!(c.matches(2026, 1, 15, 1, 0, 4));
        assert!(c.matches(2026, 1, 15, 1, 45, 4));
        assert!(!c.matches(2026, 1, 15, 1, 10, 4));
        // Vixie OR when neither dom nor dow is `*`: 2026-01-02 is Friday (dow=5), dom=2 != 1,15 -> matches via dow!
        assert!(c.matches(2026, 1, 2, 1, 15, 5));
        // 2026-01-03 is Saturday (dow=6), dom=3 -> neither matches!
        assert!(!c.matches(2026, 1, 3, 1, 15, 6));
    }

    #[test]
    fn sunday_zero_and_seven_and_star_rules() {
        let c0 = CronMask::parse_five_fields(["0", "0", "*", "*", "0"]).unwrap();
        let c7 = CronMask::parse_five_fields(["0", "0", "*", "*", "7"]).unwrap();
        assert_eq!(c0, c7);
        // 2026-01-04 is Sunday (dow=0)
        assert!(c0.matches(2026, 1, 4, 0, 0, 0));
        assert!(!c0.matches(2026, 1, 5, 0, 0, 1));

        // Explicit `1-31` is NOT `*`, so `1-31` + `0` uses OR (matches every day!)
        let non_star = CronMask::parse_five_fields(["0", "0", "1-31", "*", "0"]).unwrap();
        assert!(non_star.matches(2026, 1, 5, 0, 0, 1));
    }

    #[test]
    fn rejects_invalid_syntax() {
        for bad in [
            ["63", "*", "*", "*", "*"],
            ["*", "24", "*", "*", "*"],
            ["*", "*", "0", "*", "*"],
            ["*", "*", "32", "*", "*"],
            ["*", "*", "*", "13", "*"],
            ["*", "*", "*", "*", "8"],
            ["*/0", "*", "*", "*", "*"],
            ["0/10", "*", "*", "*", "*"],
            ["/10", "*", "*", "*", "*"],
            ["5-2", "*", "*", "*", "*"],
            ["1,,2", "*", "*", "*", "*"],
            ["*,1", "*", "*", "*", "*"],
        ] {
            assert!(CronMask::parse_five_fields(bad).is_err(), "expected error for {bad:?}");
        }
    }

    #[test]
    fn next_after_leap_year_and_impossible_date() {
        // Every minute: 1000s -> next minute is 1020s (17 * 60)
        let every = CronMask::parse_five_fields(["*", "*", "*", "*", "*"]).unwrap();
        assert_eq!(every.next_after(1000), Some(1020));
        assert_eq!(every.next_after(1020), Some(1080));

        // Impossible Feb 31 returns None cleanly
        let feb31 = CronMask::parse_five_fields(["0", "0", "31", "2", "*"]).unwrap();
        assert_eq!(feb31.next_after(1_700_000_000), None);

        // Feb 29 across 2096 -> 2104 (2100 is NOT a leap year!)
        let feb29 = CronMask::parse_five_fields(["30", "12", "29", "2", "*"]).unwrap();
        let after_2096 = days_from_civil(2096, 3, 1) as u64 * 86_400;
        let expected_2104 = days_from_civil(2104, 2, 29) as u64 * 86_400 + 12 * 3600 + 30 * 60;
        assert_eq!(feb29.next_after(after_2096), Some(expected_2104));
    }
}
