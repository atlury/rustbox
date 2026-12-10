// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;

pub const UTMP_RECORD_SIZE: usize = 384;
pub const UTMP_RUN_LVL: i16 = 1;
pub const UTMP_BOOT_TIME: i16 = 2;
pub const UTMP_NEW_TIME: i16 = 3;
pub const UTMP_OLD_TIME: i16 = 4;
pub const UTMP_INIT_PROCESS: i16 = 5;
pub const UTMP_LOGIN_PROCESS: i16 = 6;
pub const UTMP_USER_PROCESS: i16 = 7;
pub const UTMP_DEAD_PROCESS: i16 = 8;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UtmpEntry {
    pub ut_type: i16,
    pub pid: i32,
    pub line: Vec<u8>,
    pub id: Vec<u8>,
    pub user: Vec<u8>,
    pub host: Vec<u8>,
    pub exit_termination: i16,
    pub exit_status: i16,
    pub tv_sec: i64,
}

fn cstr_slice(field: &[u8]) -> &[u8] {
    let len = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    &field[..len]
}

/// Parse Linux x86_64 384-byte `utmpx` records from `bytes`.
pub fn parse_utmp_records(bytes: &[u8]) -> Vec<UtmpEntry> {
    let mut entries = Vec::new();
    let mut off = 0;
    while off + UTMP_RECORD_SIZE <= bytes.len() {
        let rec = &bytes[off..off + UTMP_RECORD_SIZE];
        let ut_type = i16::from_le_bytes([rec[0], rec[1]]);
        let pid = i32::from_le_bytes([rec[4], rec[5], rec[6], rec[7]]);
        let line = cstr_slice(&rec[8..40]).to_vec();
        let id = cstr_slice(&rec[40..44]).to_vec();
        let user = cstr_slice(&rec[44..76]).to_vec();
        let host = cstr_slice(&rec[76..332]).to_vec();
        let exit_termination = i16::from_le_bytes([rec[332], rec[333]]);
        let exit_status = i16::from_le_bytes([rec[334], rec[335]]);
        let tv_sec = i32::from_le_bytes([rec[340], rec[341], rec[342], rec[343]]) as i64;
        entries.push(UtmpEntry {
            ut_type,
            pid,
            line,
            id,
            user,
            host,
            exit_termination,
            exit_status,
            tv_sec,
        });
        off += UTMP_RECORD_SIZE;
    }
    entries
}

/// Parse integer seconds from `/proc/uptime` (e.g. `"461280.42 7102345.10\n"`).
pub fn parse_proc_uptime_secs(bytes: &[u8]) -> Option<i64> {
    let mut i = 0;
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    let mut secs: i64 = 0;
    let mut digits = 0;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        secs = secs.checked_mul(10)?.checked_add((bytes[i] - b'0') as i64)?;
        digits += 1;
        i += 1;
    }
    if digits == 0 {
        None
    } else {
        Some(secs)
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_uptime_and_loadavg() {
        assert_eq!(parse_proc_uptime_secs(b"461280.42 1234.5\n"), Some(461280));
        assert_eq!(
            parse_proc_loadavg(b"1.83 0.07 12.40 1/200 1234\n"),
            Some([183, 7, 1240])
        );
        assert_eq!(hms_utc(16 * 3600 + 43 * 60 + 45), (16, 43, 45));
    }
}
