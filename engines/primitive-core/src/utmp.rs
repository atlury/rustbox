// SPDX-License-Identifier: GPL-3.0-or-later
pub const MONTH_ABBR: [&[u8; 3]; 12] = [
    b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov", b"Dec",
];

pub fn unix_to_ymd_hms_utc(unix_secs: i64) -> (i64, u8, u8, u8, u8, u8) {
    let days = unix_secs.div_euclid(86400);
    let (h, m, s) = hms_utc(unix_secs);
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u8;
    let month = (if mp < 10 { mp + 3 } else { mp - 9 }) as u8;
    let year = y + i64::from(month <= 2);
    (year, month, d, h, m, s)
}

pub fn hms_utc(unix_secs: i64) -> (u8, u8, u8) {
    let day_secs = unix_secs.rem_euclid(86400) as u32;
    let h = (day_secs / 3600) as u8;
    let m = ((day_secs % 3600) / 60) as u8;
    let s = (day_secs % 60) as u8;
    (h, m, s)
}

/// Parse `/proc/loadavg` first 3 numbers scaled by 100 (e.g. `"1.83 1.67 1.48 ..."`).
pub fn parse_proc_loadavg(bytes: &[u8]) -> Option<[u32; 3]> {
    let mut out = [0u32; 3];
    let mut i = 0;
    let mut idx = 0;
    while idx < 3 {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let mut whole: u32 = 0;
        let mut digits = 0;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            whole = whole.checked_mul(10)?.checked_add((bytes[i] - b'0') as u32)?;
            digits += 1;
            i += 1;
        }
        if digits == 0 {
            return None;
        }
        let mut frac: u32 = 0;
        if i < bytes.len() && bytes[i] == b'.' {
            i += 1;
            let mut fcount = 0;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                if fcount < 2 {
                    frac = frac * 10 + (bytes[i] - b'0') as u32;
                }
                fcount += 1;
                i += 1;
            }
            if fcount == 1 {
                frac *= 10;
            }
        }
        out[idx] = whole.checked_mul(100)?.checked_add(frac)?;
        idx += 1;
    }
    Some(out)
}
