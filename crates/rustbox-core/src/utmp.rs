// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;

pub const UTMP_RECORD_SIZE: usize = 384;
pub const UTMP_BOOT_TIME: i16 = 2;
pub const UTMP_USER_PROCESS: i16 = 7;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UtmpEntry {
    pub ut_type: i16,
    pub pid: i32,
    pub user: Vec<u8>,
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
        let user = cstr_slice(&rec[44..76]).to_vec();
        let tv_sec = i32::from_le_bytes([rec[340], rec[341], rec[342], rec[343]]) as i64;
        entries.push(UtmpEntry {
            ut_type,
            pid,
            user,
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
