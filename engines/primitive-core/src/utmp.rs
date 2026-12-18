// SPDX-License-Identifier: GPL-3.0-or-later
pub const MONTH_ABBR: [&[u8; 3]; 12] = [
    b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov", b"Dec",
];

pub fn unix_to_ymd_hms_utc(unix_secs: i64) -> (i64, u8, u8, u8, u8, u8) {
    let (year, month, d) = crate::posixtm::civil_from_days(unix_secs.div_euclid(86400));
    let (h, m, s) = hms_utc(unix_secs);
    (year, month as u8, d as u8, h, m, s)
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
            if fcount == 0 {
                return None;
            }
            if fcount == 1 {
                frac *= 10;
            }
        }
        if i < bytes.len() && !bytes[i].is_ascii_whitespace() {
            return None;
        }
        out[idx] = whole.checked_mul(100)?.checked_add(frac)?;
        idx += 1;
    }
    Some(out)
}
