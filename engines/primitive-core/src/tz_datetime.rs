// SPDX-License-Identifier: GPL-3.0-or-later

//! Clean-room timezone (TZif v1/v2/v3 + POSIX TZ) and GNU `parse_datetime` engine.

extern crate alloc;

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;

use crate::posixtm::{civil_from_days, days_from_civil};

#[derive(Clone, Debug, PartialEq, Eq)]
struct TzType {
    gmtoff: i32,
    isdst: bool,
    abbr: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum PosixRule {
    MonthWeekDay { m: u8, w: u8, d: u8, time_sec: i32 }, // m: 1..=12, w: 1..=5, d: 0..=6
    JulianOneBased { j: u16, time_sec: i32 },           // 1..=365 (no Feb 29)
    JulianZeroBased { n: u16, time_sec: i32 },          // 0..=365 (counts Feb 29)
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PosixTz {
    std_abbr: Vec<u8>,
    std_offset: i32, // East of UTC in seconds (POSIX sign inverted!)
    dst: Option<PosixDst>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PosixDst {
    dst_abbr: Vec<u8>,
    dst_offset: i32,
    start: PosixRule,
    end: PosixRule,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum TzKind {
    Utc,
    Fixed {
        offset: i32,
        abbr: Vec<u8>,
    },
    Posix(PosixTz),
    Tzif {
        transitions: Vec<i64>,
        type_idxs: Vec<u8>,
        types: Vec<TzType>,
        footer: Option<PosixTz>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TzRule {
    pub raw_spec: Vec<u8>,
    kind: TzKind,
}

fn is_leap_year(y: i64) -> bool {
    y % 4 == 0 && (y % 100 != 0 || y % 400 == 0)
}

fn days_in_month(y: i64, m: i64) -> i64 {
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

fn parse_posix_abbr(s: &[u8]) -> Option<(Vec<u8>, usize)> {
    if s.is_empty() {
        return None;
    }
    if s[0] == b'<' {
        let close = s[1..].iter().position(|&b| b == b'>')?;
        let abbr = &s[1..1 + close];
        if abbr.is_empty() {
            return None;
        }
        return Some((abbr.to_vec(), 2 + close));
    }
    let mut end = 0usize;
    while end < s.len() && s[end].is_ascii_alphabetic() {
        end += 1;
    }
    if end < 3 {
        return None;
    }
    Some((s[..end].to_vec(), end))
}

fn parse_hms_offset(s: &[u8], default_sign: i32) -> Option<(i32, usize)> {
    let mut i = 0usize;
    let sign = if s.get(i) == Some(&b'-') {
        i += 1;
        -1i32
    } else if s.get(i) == Some(&b'+') {
        i += 1;
        1i32
    } else {
        default_sign
    };
    let h_start = i;
    while i < s.len() && s[i].is_ascii_digit() {
        i += 1;
    }
    if i == h_start {
        return None;
    }
    let hh = parse_ascii_i32(&s[h_start..i])?;
    let mut mm = 0i32;
    let mut ss = 0i32;
    if s.get(i) == Some(&b':') {
        i += 1;
        let m_start = i;
        while i < s.len() && s[i].is_ascii_digit() {
            i += 1;
        }
        if i == m_start {
            return None;
        }
        mm = parse_ascii_i32(&s[m_start..i])?;
        if s.get(i) == Some(&b':') {
            i += 1;
            let s_start = i;
            while i < s.len() && s[i].is_ascii_digit() {
                i += 1;
            }
            if i == s_start {
                return None;
            }
            ss = parse_ascii_i32(&s[s_start..i])?;
        }
    }
    let secs = hh.checked_mul(3600)?.checked_add(mm * 60 + ss)?;
    Some((sign * secs, i))
}

fn parse_ascii_i32(s: &[u8]) -> Option<i32> {
    if s.is_empty() || !s.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut acc = 0i32;
    for &b in s {
        acc = acc.checked_mul(10)?.checked_add(i32::from(b - b'0'))?;
    }
    Some(acc)
}

fn parse_dst_rule(s: &[u8]) -> Option<(PosixRule, usize)> {
    let mut i = 0usize;
    let rule = if s.get(i) == Some(&b'M') || s.get(i) == Some(&b'm') {
        i += 1;
        let m_start = i;
        while i < s.len() && s[i].is_ascii_digit() {
            i += 1;
        }
        let m = parse_ascii_i32(&s[m_start..i])?;
        if s.get(i) != Some(&b'.') {
            return None;
        }
        i += 1;
        let w_start = i;
        while i < s.len() && s[i].is_ascii_digit() {
            i += 1;
        }
        let w = parse_ascii_i32(&s[w_start..i])?;
        if s.get(i) != Some(&b'.') {
            return None;
        }
        i += 1;
        let d_start = i;
        while i < s.len() && s[i].is_ascii_digit() {
            i += 1;
        }
        let d = parse_ascii_i32(&s[d_start..i])?;
        if !(1..=12).contains(&m) || !(1..=5).contains(&w) || !(0..=6).contains(&d) {
            return None;
        }
        let time_sec = if s.get(i) == Some(&b'/') {
            i += 1;
            let (t, used) = parse_hms_offset(&s[i..], 1)?;
            i += used;
            t
        } else {
            7200
        };
        PosixRule::MonthWeekDay {
            m: m as u8,
            w: w as u8,
            d: d as u8,
            time_sec,
        }
    } else if s.get(i) == Some(&b'J') {
        i += 1;
        let j_start = i;
        while i < s.len() && s[i].is_ascii_digit() {
            i += 1;
        }
        let j = parse_ascii_i32(&s[j_start..i])?;
        if !(1..=365).contains(&j) {
            return None;
        }
        let time_sec = if s.get(i) == Some(&b'/') {
            i += 1;
            let (t, used) = parse_hms_offset(&s[i..], 1)?;
            i += used;
            t
        } else {
            7200
        };
        PosixRule::JulianOneBased {
            j: j as u16,
            time_sec,
        }
    } else {
        let n_start = i;
        while i < s.len() && s[i].is_ascii_digit() {
            i += 1;
        }
        let n = parse_ascii_i32(&s[n_start..i])?;
        if !(0..=365).contains(&n) {
            return None;
        }
        let time_sec = if s.get(i) == Some(&b'/') {
            i += 1;
            let (t, used) = parse_hms_offset(&s[i..], 1)?;
            i += used;
            t
        } else {
            7200
        };
        PosixRule::JulianZeroBased {
            n: n as u16,
            time_sec,
        }
    };
    Some((rule, i))
}

fn parse_posix_tz(spec: &[u8]) -> Option<PosixTz> {
    if spec.len() > 512 {
        return None;
    }
    let (std_abbr, mut pos) = parse_posix_abbr(spec)?;
    let (posix_off, off_len) = parse_hms_offset(&spec[pos..], 1)?;
    pos += off_len;
    let std_offset = -posix_off; // POSIX +4 is -0400 UTC

    if pos == spec.len() {
        return Some(PosixTz {
            std_abbr,
            std_offset,
            dst: None,
        });
    }

    let (dst_abbr, dst_abbr_len) = parse_posix_abbr(&spec[pos..])?;
    pos += dst_abbr_len;
    let dst_offset = if pos < spec.len() && spec[pos] != b',' {
        let (d_posix, d_len) = parse_hms_offset(&spec[pos..], 1)?;
        pos += d_len;
        -d_posix
    } else {
        std_offset + 3600
    };

    let (start, end) = if pos < spec.len() && spec[pos] == b',' {
        pos += 1;
        let (r1, l1) = parse_dst_rule(&spec[pos..])?;
        pos += l1;
        if spec.get(pos) != Some(&b',') {
            return None;
        }
        pos += 1;
        let (r2, l2) = parse_dst_rule(&spec[pos..])?;
        pos += l2;
        if pos != spec.len() {
            return None;
        }
        (r1, r2)
    } else if pos == spec.len() {
        // Default US rule
        (
            PosixRule::MonthWeekDay {
                m: 3,
                w: 2,
                d: 0,
                time_sec: 7200,
            },
            PosixRule::MonthWeekDay {
                m: 11,
                w: 1,
                d: 0,
                time_sec: 7200,
            },
        )
    } else {
        return None;
    };

    Some(PosixTz {
        std_abbr,
        std_offset,
        dst: Some(PosixDst {
            dst_abbr,
            dst_offset,
            start,
            end,
        }),
    })
}

fn rule_local_transition_sec(year: i64, rule: &PosixRule) -> i64 {
    match *rule {
        PosixRule::MonthWeekDay { m, w, d, time_sec } => {
            let mi = i64::from(m);
            let dim = days_in_month(year, mi);
            let first_days = days_from_civil(year, mi, 1);
            let first_wday = (first_days + 4).rem_euclid(7);
            let first_target = 1 + (i64::from(d) - first_wday).rem_euclid(7);
            let mut day = first_target + (i64::from(w) - 1) * 7;
            if day > dim {
                day -= 7;
            }
            days_from_civil(year, mi, day) * 86_400 + i64::from(time_sec)
        }
        PosixRule::JulianOneBased { j, time_sec } => {
            let base = days_from_civil(year, 1, 1);
            let mut doy0 = i64::from(j) - 1;
            if is_leap_year(year) && doy0 >= 59 {
                doy0 += 1;
            }
            (base + doy0) * 86_400 + i64::from(time_sec)
        }
        PosixRule::JulianZeroBased { n, time_sec } => {
            let base = days_from_civil(year, 1, 1);
            (base + i64::from(n)) * 86_400 + i64::from(time_sec)
        }
    }
}

impl PosixTz {
    fn resolve_utc(&self, utc_sec: i64) -> (i32, bool, Vec<u8>) {
        let Some(ref dst) = self.dst else {
            return (self.std_offset, false, self.std_abbr.clone());
        };
        let approx_year = civil_from_days((utc_sec + i64::from(self.std_offset)).div_euclid(86_400)).0;
        let start_utc = rule_local_transition_sec(approx_year, &dst.start) - i64::from(self.std_offset);
        let end_utc = rule_local_transition_sec(approx_year, &dst.end) - i64::from(dst.dst_offset);
        let in_dst = if start_utc < end_utc {
            utc_sec >= start_utc && utc_sec < end_utc
        } else {
            utc_sec >= start_utc || utc_sec < end_utc
        };
        if in_dst {
            (dst.dst_offset, true, dst.dst_abbr.clone())
        } else {
            (self.std_offset, false, self.std_abbr.clone())
        }
    }
}

fn be_u32(b: &[u8]) -> Option<usize> {
    if b.len() < 4 {
        return None;
    }
    Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize)
}

fn be_i32(b: &[u8]) -> Option<i32> {
    if b.len() < 4 {
        return None;
    }
    Some(i32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

fn be_i64(b: &[u8]) -> Option<i64> {
    if b.len() < 8 {
        return None;
    }
    Some(i64::from_be_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
}

fn parse_tzif_block(data: &[u8], off: usize, is_64: bool) -> Option<(Vec<i64>, Vec<u8>, Vec<TzType>, usize)> {
    if data.len() < off + 44 || &data[off..off + 4] != b"TZif" {
        return None;
    }
    let isutcnt = be_u32(&data[off + 20..])?;
    let isstdcnt = be_u32(&data[off + 24..])?;
    let leapcnt = be_u32(&data[off + 28..])?;
    let timecnt = be_u32(&data[off + 32..])?;
    let typecnt = be_u32(&data[off + 36..])?;
    let charcnt = be_u32(&data[off + 40..])?;
    if typecnt == 0 {
        return None;
    }

    let time_sz = if is_64 { 8 } else { 4 };
    let leap_sz = if is_64 { 12 } else { 8 };
    let mut cur = off + 44;

    let trans_end = cur.checked_add(timecnt.checked_mul(time_sz)?)?;
    if trans_end > data.len() {
        return None;
    }
    let mut transitions = Vec::with_capacity(timecnt);
    for idx in 0..timecnt {
        let p = cur + idx * time_sz;
        let t = if is_64 {
            be_i64(&data[p..])?
        } else {
            i64::from(be_i32(&data[p..])?)
        };
        transitions.push(t);
    }
    cur = trans_end;

    let idxs_end = cur.checked_add(timecnt)?;
    if idxs_end > data.len() {
        return None;
    }
    let type_idxs = data[cur..idxs_end].to_vec();
    cur = idxs_end;

    let types_end = cur.checked_add(typecnt.checked_mul(6)?)?;
    let chars_end = types_end.checked_add(charcnt)?;
    if chars_end > data.len() {
        return None;
    }
    let chars = &data[types_end..chars_end];
    let mut types = Vec::with_capacity(typecnt);
    for t_idx in 0..typecnt {
        let p = cur + t_idx * 6;
        let gmtoff = be_i32(&data[p..])?;
        let isdst = data[p + 4] != 0;
        let abbr_off = usize::from(data[p + 5]);
        let abbr = if abbr_off < chars.len() {
            let nul = chars[abbr_off..]
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(chars.len() - abbr_off);
            chars[abbr_off..abbr_off + nul].to_vec()
        } else {
            Vec::new()
        };
        types.push(TzType {
            gmtoff,
            isdst,
            abbr,
        });
    }
    cur = chars_end;
    cur = cur
        .checked_add(leapcnt.checked_mul(leap_sz)?)?
        .checked_add(isstdcnt)?
        .checked_add(isutcnt)?;
    if cur > data.len() {
        return None;
    }
    Some((transitions, type_idxs, types, cur))
}

fn skip_tzif_v1_block(data: &[u8]) -> Option<usize> {
    if data.len() < 44 || &data[..4] != b"TZif" {
        return None;
    }
    let isutcnt = be_u32(&data[20..])?;
    let isstdcnt = be_u32(&data[24..])?;
    let leapcnt = be_u32(&data[28..])?;
    let timecnt = be_u32(&data[32..])?;
    let typecnt = be_u32(&data[36..])?;
    let charcnt = be_u32(&data[40..])?;
    if typecnt == 0 {
        return None;
    }
    let end = 44usize
        .checked_add(timecnt.checked_mul(5)?)?
        .checked_add(typecnt.checked_mul(6)?)?
        .checked_add(charcnt)?
        .checked_add(leapcnt.checked_mul(8)?)?
        .checked_add(isstdcnt)?
        .checked_add(isutcnt)?;
    (end <= data.len()).then_some(end)
}

fn parse_tzif_bytes(data: &[u8]) -> Option<TzKind> {
    if data.len() < 44 || &data[..4] != b"TZif" {
        return None;
    }
    let ver = data[4];
    if ver == b'2' || ver == b'3' || ver == b'4' {
        let next_off = skip_tzif_v1_block(data)?;
        if let Some((transitions, type_idxs, types, end_off)) = parse_tzif_block(data, next_off, true) {
            let mut footer = None;
            if end_off + 2 <= data.len() && data[end_off] == b'\n' {
                let tail = &data[end_off + 1..];
                if let Some(nl) = tail.iter().position(|&b| b == b'\n') {
                    footer = parse_posix_tz(&tail[..nl]);
                }
            }
            return Some(TzKind::Tzif {
                transitions,
                type_idxs,
                types,
                footer,
            });
        }
    }
    let (v1_trans, v1_idxs, v1_types, _) = parse_tzif_block(data, 0, false)?;
    Some(TzKind::Tzif {
        transitions: v1_trans,
        type_idxs: v1_idxs,
        types: v1_types,
        footer: None,
    })
}

pub fn zoneinfo_candidate_paths(spec: &[u8]) -> Vec<Vec<u8>> {
    let name = spec.strip_prefix(b":").unwrap_or(spec);
    if name.is_empty() || name.len() > 256 || name.starts_with(b"/") {
        return Vec::new();
    }
    if name.split(|&b| b == b'/').any(|seg| seg == b"..") {
        return Vec::new();
    }
    let mut p1 = b"/usr/share/zoneinfo/".to_vec();
    p1.extend_from_slice(name);
    let mut p2 = b"/usr/lib/zoneinfo/".to_vec();
    p2.extend_from_slice(name);
    vec![p1, p2]
}

impl TzRule {
    pub fn utc() -> Self {
        Self {
            raw_spec: b"UTC0".to_vec(),
            kind: TzKind::Utc,
        }
    }

    pub fn from_env_or_zoneinfo(spec: &[u8], tzif_bytes: Option<&[u8]>) -> Self {
        let raw_spec = spec.to_vec();
        if spec.is_empty()
            || spec == b"UTC"
            || spec == b"UTC0"
            || spec == b"Universal"
            || spec == b"Etc/UTC"
        {
            return Self {
                raw_spec,
                kind: TzKind::Fixed {
                    offset: 0,
                    abbr: b"UTC".to_vec(),
                },
            };
        }
        if spec == b"GMT" || spec == b"GMT0" || spec == b"Etc/GMT" {
            return Self {
                raw_spec,
                kind: TzKind::Fixed {
                    offset: 0,
                    abbr: b"GMT".to_vec(),
                },
            };
        }
        if let Some(bytes) = tzif_bytes {
            if let Some(kind) = parse_tzif_bytes(bytes) {
                return Self { raw_spec, kind };
            }
        }
        if let Some(ptz) = parse_posix_tz(spec.strip_prefix(b":").unwrap_or(spec)) {
            return Self {
                raw_spec,
                kind: TzKind::Posix(ptz),
            };
        }
        Self {
            raw_spec,
            kind: TzKind::Fixed {
                offset: 0,
                abbr: b"UTC".to_vec(),
            },
        }
    }

    pub fn resolve_utc(&self, utc_sec: i64) -> (i32, bool, Vec<u8>) {
        match &self.kind {
            TzKind::Utc => (0, false, b"UTC".to_vec()),
            TzKind::Fixed { offset, abbr } => (*offset, false, abbr.clone()),
            TzKind::Posix(ptz) => ptz.resolve_utc(utc_sec),
            TzKind::Tzif {
                transitions,
                type_idxs,
                types,
                footer,
            } => {
                if transitions.is_empty() {
                    let t = types.first();
                    return t.map_or((0, false, b"UTC".to_vec()), |tt| {
                        (tt.gmtoff, tt.isdst, tt.abbr.clone())
                    });
                }
                if utc_sec < transitions[0] {
                    let chosen = types
                        .iter()
                        .find(|tt| !tt.isdst)
                        .or_else(|| types.first());
                    return chosen.map_or((0, false, b"UTC".to_vec()), |tt| {
                        (tt.gmtoff, tt.isdst, tt.abbr.clone())
                    });
                }
                let last = *transitions.last().unwrap_or(&0);
                if utc_sec >= last {
                    if let Some(ptz) = footer {
                        return ptz.resolve_utc(utc_sec);
                    }
                }
                let pos = transitions.partition_point(|&t| t <= utc_sec);
                let idx = pos.saturating_sub(1).min(type_idxs.len().saturating_sub(1));
                let t_idx = usize::from(type_idxs[idx]);
                types.get(t_idx).map_or((0, false, b"UTC".to_vec()), |tt| {
                    (tt.gmtoff, tt.isdst, tt.abbr.clone())
                })
            }
        }
    }

    pub fn resolve_utc_offset(&self, utc_sec: i64) -> i32 {
        match &self.kind {
            TzKind::Utc => 0,
            TzKind::Fixed { offset, .. } => *offset,
            TzKind::Posix(ptz) => ptz.resolve_utc(utc_sec).0,
            TzKind::Tzif {
                transitions,
                type_idxs,
                types,
                footer,
            } => {
                if transitions.is_empty() {
                    return types.first().map_or(0, |tt| tt.gmtoff);
                }
                if utc_sec < transitions[0] {
                    return types
                        .iter()
                        .find(|tt| !tt.isdst)
                        .or_else(|| types.first())
                        .map_or(0, |tt| tt.gmtoff);
                }
                let last = *transitions.last().unwrap_or(&0);
                if utc_sec >= last {
                    if let Some(ptz) = footer {
                        return ptz.resolve_utc(utc_sec).0;
                    }
                }
                let pos = transitions.partition_point(|&t| t <= utc_sec);
                let idx = pos.saturating_sub(1).min(type_idxs.len().saturating_sub(1));
                types.get(usize::from(type_idxs[idx])).map_or(0, |tt| tt.gmtoff)
            }
        }
    }

    pub fn local_to_utc(
        &self,
        local_sec: i64,
        dst_hint: Option<bool>,
    ) -> Result<(i64, i32, bool, Vec<u8>), ()> {
        let mut candidate_offsets = [0i32; 5];
        let mut n_cand = 0usize;
        for probe_delta in [-86400i64, 0, 86400, -14 * 86400, 14 * 86400] {
            let off = self.resolve_utc_offset(local_sec.saturating_add(probe_delta));
            if !candidate_offsets[..n_cand].contains(&off) {
                candidate_offsets[n_cand] = off;
                n_cand += 1;
            }
        }
        let mut matches: Vec<(i64, i32, bool, Vec<u8>)> = Vec::with_capacity(n_cand);
        for &off in &candidate_offsets[..n_cand] {
            let u = local_sec - i64::from(off);
            let (check_off, isdst, abbr) = self.resolve_utc(u);
            if check_off == off {
                matches.push((u, check_off, isdst, abbr));
            }
        }
        if matches.is_empty() {
            return Err(());
        }
        if matches.len() > 1 {
            if let Some(want_dst) = dst_hint {
                if let Some(found) = matches.iter().find(|m| m.2 == want_dst) {
                    return Ok(found.clone());
                }
            }
            if let Some(found) = matches.iter().find(|m| !m.2) {
                return Ok(found.clone());
            }
        }
        Ok(matches.into_iter().next().unwrap())
    }
}

pub fn load_tz_rule<F>(spec: &[u8], loader: &mut F) -> TzRule
where
    F: FnMut(&[u8]) -> Option<Vec<u8>> + ?Sized,
{
    let mut loaded: Option<Vec<u8>> = None;
    for path in zoneinfo_candidate_paths(spec) {
        if let Some(bytes) = loader(&path) {
            if bytes.len() >= 44 && &bytes[..4] == b"TZif" {
                loaded = Some(bytes);
                break;
            }
        }
    }
    TzRule::from_env_or_zoneinfo(spec, loaded.as_deref())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedDateTime {
    pub sec: i64,
    pub nsec: i64,
    pub is_now: bool,
    pub debug_lines: Vec<Vec<u8>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RelUnit {
    Year,
    Month,
    Week,
    Day,
    Hour,
    Minute,
    Second,
}

#[derive(Clone, Copy, Default)]
struct RelAdjust {
    years: i64,
    months: i64,
    days: i64,
    hours: i64,
    minutes: i64,
    seconds: i64,
    ns: i64,
}

#[derive(Clone)]
enum ZoneToken {
    Offset(i32),
    LocalDst(bool),
}

#[inline]
fn lower32<'a>(word: &[u8], buf: &'a mut [u8; 32]) -> &'a [u8] {
    if word.len() > 32 {
        return b"";
    }
    for (d, &s) in buf[..word.len()].iter_mut().zip(word) {
        *d = s.to_ascii_lowercase();
    }
    &buf[..word.len()]
}

#[inline]
fn upper32<'a>(word: &[u8], buf: &'a mut [u8; 32]) -> &'a [u8] {
    if word.len() > 32 {
        return b"";
    }
    for (d, &s) in buf[..word.len()].iter_mut().zip(word) {
        *d = s.to_ascii_uppercase();
    }
    &buf[..word.len()]
}

fn month_from_name(word: &[u8]) -> Option<i64> {
    let mut buf = [0u8; 32];
    match lower32(word, &mut buf) {
        b"jan" | b"january" => Some(1),
        b"feb" | b"february" => Some(2),
        b"mar" | b"march" => Some(3),
        b"apr" | b"april" => Some(4),
        b"may" => Some(5),
        b"jun" | b"june" => Some(6),
        b"jul" | b"july" => Some(7),
        b"aug" | b"august" => Some(8),
        b"sep" | b"sept" | b"september" => Some(9),
        b"oct" | b"october" => Some(10),
        b"nov" | b"november" => Some(11),
        b"dec" | b"december" => Some(12),
        _ => None,
    }
}

fn weekday_from_name(word: &[u8]) -> Option<i64> {
    let mut buf = [0u8; 32];
    match lower32(word, &mut buf) {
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

fn ordinal_word(word: &[u8]) -> Option<i64> {
    let mut buf = [0u8; 32];
    match lower32(word, &mut buf) {
        b"last" => Some(-1),
        b"this" => Some(0),
        b"next" => Some(1),
        b"first" => Some(1),
        b"second" => Some(2),
        b"third" => Some(3),
        b"fourth" => Some(4),
        b"fifth" => Some(5),
        b"sixth" => Some(6),
        b"seventh" => Some(7),
        b"eighth" => Some(8),
        b"ninth" => Some(9),
        b"tenth" => Some(10),
        b"eleventh" => Some(11),
        b"twelfth" => Some(12),
        _ => None,
    }
}

fn rel_unit_from_name(word: &[u8]) -> Option<(RelUnit, i64)> {
    let mut buf = [0u8; 32];
    match lower32(word, &mut buf) {
        b"year" | b"years" => Some((RelUnit::Year, 1)),
        b"month" | b"months" => Some((RelUnit::Month, 1)),
        b"fortnight" | b"fortnights" => Some((RelUnit::Week, 2)),
        b"week" | b"weeks" => Some((RelUnit::Week, 1)),
        b"day" | b"days" => Some((RelUnit::Day, 1)),
        b"hour" | b"hours" | b"hr" | b"hrs" => Some((RelUnit::Hour, 1)),
        b"minute" | b"minutes" | b"min" | b"mins" => Some((RelUnit::Minute, 1)),
        b"second" | b"seconds" | b"sec" | b"secs" => Some((RelUnit::Second, 1)),
        _ => None,
    }
}

fn military_zone_offset(ch: u8) -> Option<i32> {
    let up = ch.to_ascii_uppercase();
    let hours = match up {
        b'A'..=b'I' => i32::from(up - b'A' + 1),
        b'K'..=b'M' => i32::from(up - b'A'), // K=10, L=11, M=12
        b'N'..=b'Y' => -(i32::from(up - b'N' + 1)),
        b'Z' => 0,
        _ => return None,
    };
    Some(hours * 3600)
}

fn zone_from_word(word: &[u8]) -> Option<ZoneToken> {
    if word.len() == 1 {
        return military_zone_offset(word[0]).map(ZoneToken::Offset);
    }
    let mut buf = [0u8; 32];
    let up = upper32(word, &mut buf);
    for prefix in [b"UTC".as_slice(), b"GMT".as_slice(), b"UT".as_slice()] {
        if let Some(rest) = up.strip_prefix(prefix) {
            if !rest.is_empty() && (rest[0] == b'+' || rest[0] == b'-') {
                if let Some(off) = parse_signed_zone_offset(rest) {
                    return Some(ZoneToken::Offset(off));
                }
            }
        }
    }
    match up {
        b"UTC" | b"UT" | b"GMT" => Some(ZoneToken::Offset(0)),
        b"EST" => Some(ZoneToken::Offset(-5 * 3600)),
        b"EDT" => Some(ZoneToken::LocalDst(true)),
        b"CST" => Some(ZoneToken::Offset(-6 * 3600)),
        b"CDT" => Some(ZoneToken::Offset(-5 * 3600)),
        b"MST" => Some(ZoneToken::Offset(-7 * 3600)),
        b"MDT" => Some(ZoneToken::Offset(-6 * 3600)),
        b"PST" => Some(ZoneToken::Offset(-8 * 3600)),
        b"PDT" => Some(ZoneToken::Offset(-7 * 3600)),
        b"CET" => Some(ZoneToken::Offset(3600)),
        b"CEST" => Some(ZoneToken::Offset(2 * 3600)),
        b"EET" => Some(ZoneToken::LocalDst(false)),
        b"EEST" => Some(ZoneToken::LocalDst(true)),
        b"JST" => Some(ZoneToken::Offset(9 * 3600)),
        b"BST" => Some(ZoneToken::Offset(3600)),
        b"IST" => Some(ZoneToken::Offset(5 * 3600 + 1800)),
        _ => None,
    }
}

fn extract_leading_tz(raw: &[u8]) -> Result<(Option<Vec<u8>>, &[u8]), ()> {
    let mut i = 0usize;
    while i < raw.len() && raw[i].is_ascii_whitespace() {
        i += 1;
    }
    if raw.len() >= i + 4 && raw[i..i + 4].eq_ignore_ascii_case(b"TZ=\"") {
        let mut p = i + 4;
        let mut tz = Vec::new();
        let mut closed = false;
        while p < raw.len() {
            if raw[p] == b'\\' && p + 1 < raw.len() {
                tz.push(raw[p + 1]);
                p += 2;
            } else if raw[p] == b'"' {
                closed = true;
                p += 1;
                break;
            } else {
                tz.push(raw[p]);
                p += 1;
            }
        }
        if !closed {
            return Err(());
        }
        return Ok((Some(tz), &raw[p..]));
    }
    Ok((None, raw))
}

fn strip_paren_comments(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut depth = 0usize;
    for &b in raw {
        if b == b'(' {
            depth += 1;
        } else if b == b')' {
            if depth > 0 {
                depth -= 1;
            } else {
                out.push(b);
            }
        } else if depth == 0 {
            out.push(b);
        }
    }
    out
}

fn parse_i64_digits(s: &[u8]) -> Option<i64> {
    if s.is_empty() || !s.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut v = 0i64;
    for &b in s {
        v = v.checked_mul(10)?.checked_add(i64::from(b - b'0'))?;
    }
    Some(v)
}

fn parse_frac_ns(s: &[u8]) -> Option<i64> {
    if s.is_empty() || !s.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut ns = 0i64;
    let mut digits = 0usize;
    for &b in s {
        if digits < 9 {
            ns = ns * 10 + i64::from(b - b'0');
        }
        digits += 1;
    }
    while digits < 9 {
        ns *= 10;
        digits += 1;
    }
    Some(ns)
}

/// Parse the seconds after an epoch timestamp's `@`, rounding down to nanoseconds.
pub fn parse_epoch_seconds(input: &[u8]) -> Option<(i64, i64)> {
    let (whole, fraction) = match input.iter().position(|&b| b == b'.') {
        Some(dot) => (&input[..dot], &input[dot + 1..]),
        None => return Some((core::str::from_utf8(input).ok()?.parse().ok()?, 0)),
    };
    let seconds: i64 = core::str::from_utf8(whole).ok()?.parse().ok()?;
    let ns = parse_frac_ns(fraction)?;
    if whole.starts_with(b"-") {
        let discarded = fraction.get(9..).unwrap_or_default().iter().any(|&b| b != b'0');
        if ns != 0 || discarded {
            return Some((seconds.checked_sub(1)?, 1_000_000_000 - ns - i64::from(discarded)));
        }
    }
    Some((seconds, ns))
}

fn parse_signed_zone_offset(tok: &[u8]) -> Option<i32> {
    let (sign, rest) = if let Some(r) = tok.strip_prefix(b"+") {
        (1i32, r)
    } else if let Some(r) = tok.strip_prefix(b"-") {
        (-1i32, r)
    } else {
        return None;
    };
    if let Some(colon) = rest.iter().position(|&b| b == b':') {
        let hh = parse_i64_digits(&rest[..colon])?;
        let after = &rest[colon + 1..];
        let (mm, ss) = if let Some(c2) = after.iter().position(|&b| b == b':') {
            (
                parse_i64_digits(&after[..c2])?,
                parse_i64_digits(&after[c2 + 1..])?,
            )
        } else {
            (parse_i64_digits(after)?, 0)
        };
        if mm > 99 || ss >= 60 || hh > 24 {
            return None;
        }
        return Some(sign * ((hh as i32) * 3600 + (mm as i32) * 60 + (ss as i32)));
    }
    match rest.len() {
        1 | 2 => {
            let hh = parse_i64_digits(rest)?;
            if hh > 24 {
                return None;
            }
            Some(sign * (hh as i32) * 3600)
        }
        3 => {
            let hh = parse_i64_digits(&rest[..1])?;
            let mm = parse_i64_digits(&rest[1..3])?;
            if mm > 99 {
                return None;
            }
            Some(sign * ((hh as i32) * 3600 + (mm as i32) * 60))
        }
        4 => {
            let hh = parse_i64_digits(&rest[..2])?;
            let mm = parse_i64_digits(&rest[2..4])?;
            if mm > 99 || hh > 24 {
                return None;
            }
            Some(sign * ((hh as i32) * 3600 + (mm as i32) * 60))
        }
        _ => None,
    }
}

fn format_utc_offset_tag(off: i32) -> Vec<u8> {
    let sign = if off < 0 { '-' } else { '+' };
    let abs = off.unsigned_abs();
    let hh = abs / 3600;
    let mm = (abs % 3600) / 60;
    let ss = abs % 60;
    if ss != 0 {
        format!("{sign}{hh:02}:{mm:02}:{ss:02}").into_bytes()
    } else if mm != 0 {
        format!("{sign}{hh:02}:{mm:02}").into_bytes()
    } else {
        format!("{sign}{hh:02}").into_bytes()
    }
}

fn split_tokens(s: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < s.len() {
        if s[i].is_ascii_whitespace() || s[i] == b',' {
            i += 1;
            continue;
        }
        // Check ISO 8601 `date[Tt]time[+-offset|Z]` compound token
        let start = i;
        while i < s.len() && !s[i].is_ascii_whitespace() && s[i] != b',' {
            i += 1;
        }
        let tok = &s[start..i];
        // Split inline `T` in `YYYY-MM-DDTHH:MM...`
        if let Some(t_pos) = tok.iter().position(|&b| b == b'T' || b == b't') {
            if t_pos >= 8 && tok[..t_pos].iter().all(|b| b.is_ascii_digit() || *b == b'-') {
                let rhs = &tok[t_pos + 1..];
                if !rhs.is_empty() && rhs[0].is_ascii_digit() {
                    out.push(tok[..t_pos].to_vec());
                    push_time_and_trailing_zone(&mut out, rhs);
                    continue;
                }
            }
        }
        if tok.contains(&b':') {
            push_time_and_trailing_zone(&mut out, tok);
            continue;
        }
        if tok.len() >= 2 && matches!(tok[0], b'+' | b'-') && tok[1].is_ascii_digit() {
            // Check e.g. `+961062237` vs `2026-01-01`
            out.push(tok.to_vec());
            continue;
        }
        out.push(tok.to_vec());
    }
    out
}

fn push_time_and_trailing_zone(out: &mut Vec<Vec<u8>>, tok: &[u8]) {
    if matches!(tok.first(), Some(&b'+') | Some(&b'-')) {
        out.push(tok.to_vec());
        return;
    }
    if let Some(split_pos) = tok
        .iter()
        .enumerate()
        .position(|(idx, &b)| idx > 0 && matches!(b, b'+' | b'-' | b'Z' | b'z' | b'A'..=b'Z' | b'a'..=b'z'))
    {
        let lhs = &tok[..split_pos];
        let rhs = &tok[split_pos..];
        if rhs.eq_ignore_ascii_case(b"am") || rhs.eq_ignore_ascii_case(b"pm") {
            out.push(lhs.to_vec());
            out.push(rhs.to_vec());
        } else if matches!(rhs.first(), Some(&b'+') | Some(&b'-')) || rhs.len() == 1 {
            out.push(lhs.to_vec());
            out.push(rhs.to_vec());
        } else {
            out.push(tok.to_vec());
        }
    } else {
        out.push(tok.to_vec());
    }
}

macro_rules! dbg_push {
    ($en:expr, $dbg:expr, $val:expr) => {
        if $en {
            ($dbg).push($val);
        }
    };
}

fn push_rel_debug(debug_mode: bool, debug: &mut Vec<Vec<u8>>, rel: &RelAdjust) {
    if !debug_mode {
        return;
    }
    let mut parts: Vec<alloc::string::String> = Vec::new();
    if rel.years != 0 {
        parts.push(format!("{:+} year(s)", rel.years));
    }
    if rel.months != 0 {
        parts.push(format!("{:+} month(s)", rel.months));
    }
    if rel.days != 0 {
        parts.push(format!("{:+} day(s)", rel.days));
    }
    if rel.hours != 0 {
        parts.push(format!("{:+} hour(s)", rel.hours));
    }
    if rel.minutes != 0 {
        parts.push(format!("{:+} minutes", rel.minutes));
    }
    if rel.seconds != 0 {
        parts.push(format!("{:+} seconds", rel.seconds));
    }
    if rel.ns != 0 {
        parts.push(format!("{:+} ns", rel.ns));
    }
    if !parts.is_empty() {
        debug.push(format!("parsed relative part: {}", parts.join(" ")).into_bytes());
    }
}

fn civil_from_sec_parts(sec: i64) -> (i64, i64, i64, i64, i64, i64) {
    let (y, m, d) = civil_from_days(sec.div_euclid(86_400));
    let tod = sec.rem_euclid(86_400);
    (y, m, d, tod / 3600, (tod % 3600) / 60, tod % 60)
}

fn push_invalid_datetime_debug(
    debug_mode: bool,
    debug: &mut Vec<Vec<u8>>,
    y: i64,
    m: i64,
    d: i64,
    hh: i64,
    mm: i64,
    ss: i64,
) {
    if !debug_mode {
        return;
    }
    debug.push(b"error: invalid date/time value:".to_vec());
    debug.push(
        format!("    user provided time: '(Y-M-D) {y:04}-{m:02}-{d:02} {hh:02}:{mm:02}:{ss:02}'").into_bytes(),
    );
    debug.push(b"     possible reasons:".to_vec());
    debug.push(b"       nonexistent due to daylight-saving time;".to_vec());
    debug.push(b"       invalid day/month combination;".to_vec());
    debug.push(b"       missing timezone".to_vec());
}

fn push_final_debug(
    debug_mode: bool,
    debug: &mut Vec<Vec<u8>>,
    utc_sec: i64,
    norm_ns: i64,
    active_tz: &TzRule,
    zone_tok: Option<&ZoneToken>,
) {
    if !debug_mode {
        return;
    }
    let final_tz_line = if active_tz.raw_spec == b"UTC0"
        || active_tz.raw_spec == b"UTC"
        || matches!(zone_tok, Some(ZoneToken::Offset(0)))
    {
        b"timezone: Universal Time".to_vec()
    } else if let Some(&ZoneToken::Offset(off)) = zone_tok {
        let tag = format_utc_offset_tag(off);
        let s = core::str::from_utf8(&tag).unwrap_or("+00");
        format!("timezone: parsed date/time string ({s})").into_bytes()
    } else {
        let s = core::str::from_utf8(&active_tz.raw_spec).unwrap_or("UTC0");
        format!("timezone: TZ=\"{s}\" environment value").into_bytes()
    };
    debug.push(final_tz_line);
    let (fin_off, _, _) = match zone_tok {
        Some(&ZoneToken::Offset(off)) => (off, false, Vec::new()),
        _ => active_tz.resolve_utc(utc_sec),
    };
    let (uy, um, ud, uh, umi, us) = civil_from_sec_parts(utc_sec);
    let (ly, lm, ld, lh, lmi, ls) = civil_from_sec_parts(utc_sec + i64::from(fin_off));
    let fin_tag = format_utc_offset_tag(fin_off);
    let fin_s = core::str::from_utf8(&fin_tag).unwrap_or("+00");
    debug.push(format!("final: {utc_sec}.{norm_ns:09} (epoch-seconds)").into_bytes());
    debug.push(format!("final: (Y-M-D) {uy:04}-{um:02}-{ud:02} {uh:02}:{umi:02}:{us:02} (UTC)").into_bytes());
    debug.push(format!("final: (Y-M-D) {ly:04}-{lm:02}-{ld:02} {lh:02}:{lmi:02}:{ls:02} (UTC{fin_s})").into_bytes());
}

pub fn parse_gnu_datetime<F>(
    input: &[u8],
    now_sec: i64,
    now_nsec: i64,
    env_tz: &TzRule,
    load_tz: &mut F,
) -> Result<ParsedDateTime, Vec<Vec<u8>>>
where
    F: FnMut(&[u8]) -> Option<Vec<u8>>,
{
    parse_datetime(input, now_sec, now_nsec, env_tz, load_tz, false)
}

pub fn parse_gnu_datetime_debug<F>(
    input: &[u8],
    now_sec: i64,
    now_nsec: i64,
    env_tz: &TzRule,
    load_tz: &mut F,
    debug_mode: bool,
) -> Result<ParsedDateTime, Vec<Vec<u8>>>
where
    F: FnMut(&[u8]) -> Option<Vec<u8>>,
{
    parse_datetime(input, now_sec, now_nsec, env_tz, load_tz, debug_mode)
}

fn parse_datetime(
    input: &[u8],
    now_sec: i64,
    now_nsec: i64,
    env_tz: &TzRule,
    load_tz: &mut dyn FnMut(&[u8]) -> Option<Vec<u8>>,
    debug_mode: bool,
) -> Result<ParsedDateTime, Vec<Vec<u8>>> {
    let mut debug: Vec<Vec<u8>> = Vec::new();
    let (inline_tz_opt, body_raw) = extract_leading_tz(input).map_err(|()| debug.clone())?;
    let active_tz = match inline_tz_opt.as_deref() {
        Some(spec) => load_tz_rule(spec, load_tz),
        None => env_tz.clone(),
    };

    let clean_body = strip_paren_comments(body_raw);
    let trimmed = clean_body
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .map_or(&[][..], |s| {
            let e = clean_body
                .iter()
                .rposition(|b| !b.is_ascii_whitespace())
                .unwrap_or(s);
            &clean_body[s..=e]
        });

    if let Some(after_at) = trimmed.strip_prefix(b"@") {
        let (sec, adj_ns) = parse_epoch_seconds(after_at).ok_or_else(|| debug.clone())?;
        // The Linux broken-down time interface stores years since 1900 in a signed int.
        let utc_year = civil_from_days(sec.div_euclid(86_400)).0 - 1900;
        if !(i64::from(i32::MIN) - 1..=i64::from(i32::MAX) + 1).contains(&utc_year) {
            return Err(debug);
        }
        let local = sec + i64::from(active_tz.resolve_utc(sec).0);
        if i32::try_from(civil_from_days(local.div_euclid(86_400)).0 - 1900).is_err() {
            return Err(debug);
        }
        dbg_push!(debug_mode, debug, format!("parsed number of seconds part: number of seconds: {sec}").into_bytes());
        dbg_push!(debug_mode, debug, b"input timezone: '@timespec' - always UTC".to_vec());
        push_final_debug(debug_mode, &mut debug, sec, adj_ns, &active_tz, None);
        return Ok(ParsedDateTime {
            sec,
            nsec: adj_ns,
            is_now: false,
            debug_lines: debug,
        });
    }

    let (now_off, _, _) = active_tz.resolve_utc(now_sec);
    let now_local = now_sec + i64::from(now_off);
    let (now_year, now_month, now_day) = civil_from_days(now_local.div_euclid(86_400));
    let now_tod = now_local.rem_euclid(86_400);
    let now_hh = now_tod / 3600;
    let now_mm = (now_tod % 3600) / 60;
    let now_ss = now_tod % 60;
    let now_wday = (now_local.div_euclid(86_400) + 4).rem_euclid(7);

    let tokens = split_tokens(trimmed);
    if tokens.is_empty() || (tokens.len() == 1 && (tokens[0] == b"+" || tokens[0] == b"-")) {
        // GNU `date -d ''`, `'('`, `'+'`, `'-'` is midnight today!
        dbg_push!(debug_mode, debug, b"warning: using midnight as starting time: 00:00:00".to_vec());
        let mid_local = days_from_civil(now_year, now_month, now_day) * 86_400;
        let (sec, _, _, _) = active_tz.local_to_utc(mid_local, None).map_err(|()| debug.clone())?;
        return Ok(ParsedDateTime {
            sec,
            nsec: 0,
            is_now: false,
            debug_lines: debug,
        });
    }

    let mut has_date = false;
    let mut year_seen = false;
    let mut raw_year_adjusted = false;
    let mut raw_year_val = 0i64;
    let mut year = now_year;
    let mut month = now_month;
    let mut day = now_day;

    let mut has_time = false;
    let mut hh = 0i64;
    let mut mm = 0i64;
    let mut ss = 0i64;
    let mut nsec = 0i64;
    let mut leap_sec_extra = 0i64;

    let mut day_part: Option<(i64, i64, Vec<u8>)> = None; // (ordinal, wday, orig_word)
    let mut rel = RelAdjust::default();
    let mut has_rel_date = false;
    let mut has_rel_time = false;
    let mut saw_now = false;
    let mut zone_tok: Option<ZoneToken> = None;
    let mut pending_zone_debug: Option<Vec<u8>> = None;

    let mut i = 0usize;
    while i < tokens.len() {
        let tok = &tokens[i];
        let mut low_buf = [0u8; 32];
        let low = lower32(tok, &mut low_buf);

        if low == b"now" {
            saw_now = true;
            if !has_date && !has_time {
                year = now_year;
                month = now_month;
                day = now_day;
                hh = now_hh;
                mm = now_mm;
                ss = now_ss;
                nsec = now_nsec;
            }
            i += 1;
            continue;
        }
        if low == b"today" {
            has_rel_date = true;
            i += 1;
            continue;
        }
        if low == b"yesterday" {
            rel.days -= 1;
            has_rel_date = true;
            push_rel_debug(debug_mode, &mut debug, &rel);
            i += 1;
            continue;
        }
        if low == b"tomorrow" {
            rel.days += 1;
            has_rel_date = true;
            push_rel_debug(debug_mode, &mut debug, &rel);
            i += 1;
            continue;
        }

        // `[+-]N [unit(s)] [ago]` or signed `+` / `-` followed by number/unit token
        if tok.as_slice() == b"+" || tok.as_slice() == b"-" {
            let sign = if tok.as_slice() == b"-" { -1i64 } else { 1i64 };
            let next_tok = tokens.get(i + 1).ok_or_else(|| debug.clone())?;
            let (qty, unit_idx) = if rel_unit_from_name(next_tok).is_some() {
                (sign, i + 1)
            } else if let Some(n) = parse_i64_digits(next_tok) {
                (sign * n, i + 2)
            } else {
                return Err(debug);
            };
            let unit_tok = tokens.get(unit_idx).ok_or_else(|| debug.clone())?;
            let Some((unit, mult)) = rel_unit_from_name(unit_tok) else {
                return Err(debug);
            };
            let mut qty_eff = qty * mult;
            let mut next_i = unit_idx + 1;
            if tokens
                .get(next_i)
                .is_some_and(|w| w.eq_ignore_ascii_case(b"ago"))
            {
                qty_eff = -qty_eff;
                next_i += 1;
            }
            apply_rel_unit(&mut rel, unit, qty_eff, &mut has_rel_date, &mut has_rel_time);
            push_rel_debug(debug_mode, &mut debug, &rel);
            i = next_i;
            continue;
        }

        // Signed number: check timezone offset after `HH:MM:SS` (`+1 hour` -> `+01` zone + `hour` unit), else relative or zone.
        if (tok.starts_with(b"+") || tok.starts_with(b"-")) && tok.len() >= 2 {
            let attach_time_zone = has_time && zone_tok.is_none() && parse_signed_zone_offset(tok).is_some();
            if !attach_time_zone {
                if let Some(u_tok) = tokens.get(i + 1) {
                    if let Some((unit, mult)) = rel_unit_from_name(u_tok) {
                        let sign = if tok[0] == b'-' { -1i64 } else { 1i64 };
                        let num_s = &tok[1..];
                        let (whole, ns_part) = if let Some(dot) = num_s.iter().position(|&b| b == b'.') {
                            (
                                parse_i64_digits(&num_s[..dot]).ok_or_else(|| debug.clone())?,
                                parse_frac_ns(&num_s[dot + 1..]).ok_or_else(|| debug.clone())?,
                            )
                        } else {
                            (parse_i64_digits(num_s).ok_or_else(|| debug.clone())?, 0)
                        };
                        let mut qty_eff = sign * whole * mult;
                        let mut ns_eff = sign * ns_part;
                        let mut next_i = i + 2;
                        if tokens
                            .get(next_i)
                            .is_some_and(|w| w.eq_ignore_ascii_case(b"ago"))
                        {
                            qty_eff = -qty_eff;
                            ns_eff = -ns_eff;
                            next_i += 1;
                        }
                        apply_rel_unit(&mut rel, unit, qty_eff, &mut has_rel_date, &mut has_rel_time);
                        if unit == RelUnit::Second {
                            rel.ns += ns_eff;
                        }
                        push_rel_debug(debug_mode, &mut debug, &rel);
                        i = next_i;
                        continue;
                    }
                }
            }
            if let Some(zoff) = parse_signed_zone_offset(tok) {
                if zone_tok.is_some() {
                    return Err(debug);
                }
                if debug_mode {
                    let tag = format_utc_offset_tag(zoff);
                    let s = core::str::from_utf8(&tag).unwrap_or("+00");
                    pending_zone_debug = Some(format!("parsed zone part: UTC{s}").into_bytes());
                }
                zone_tok = Some(ZoneToken::Offset(zoff));
                i += 1;
                continue;
            }
        }

        // Bare relative unit (`hour`, `day`, etc.) without explicit number
        if let Some((unit, mult)) = rel_unit_from_name(tok) {
            let mut qty_eff = mult;
            let mut next_i = i + 1;
            if tokens
                .get(next_i)
                .is_some_and(|w| w.eq_ignore_ascii_case(b"ago"))
            {
                qty_eff = -qty_eff;
                next_i += 1;
            }
            apply_rel_unit(&mut rel, unit, qty_eff, &mut has_rel_date, &mut has_rel_time);
            push_rel_debug(debug_mode, &mut debug, &rel);
            i = next_i;
            continue;
        }

        // Unsigned number followed by relative unit: `3 days`, `1 year`, `961062237 sec`
        if tok[0].is_ascii_digit() {
            if let Some(u_tok) = tokens.get(i + 1) {
                if let Some((unit, mult)) = rel_unit_from_name(u_tok) {
                    let (whole, ns_part) = if let Some(dot) = tok.iter().position(|&b| b == b'.') {
                        (
                            parse_i64_digits(&tok[..dot]).ok_or_else(|| debug.clone())?,
                            parse_frac_ns(&tok[dot + 1..]).ok_or_else(|| debug.clone())?,
                        )
                    } else {
                        (parse_i64_digits(tok).ok_or_else(|| debug.clone())?, 0)
                    };
                    let mut qty_eff = whole * mult;
                    let mut ns_eff = ns_part;
                    let mut next_i = i + 2;
                    if tokens
                        .get(next_i)
                        .is_some_and(|w| w.eq_ignore_ascii_case(b"ago"))
                    {
                        qty_eff = -qty_eff;
                        ns_eff = -ns_eff;
                        next_i += 1;
                    }
                    apply_rel_unit(&mut rel, unit, qty_eff, &mut has_rel_date, &mut has_rel_time);
                    if unit == RelUnit::Second {
                        rel.ns += ns_eff;
                    }
                    push_rel_debug(debug_mode, &mut debug, &rel);
                    i = next_i;
                    continue;
                }
            }
        }

        // Ordinal + weekday or unit: `next mon`, `next week`, `this month`, `last friday`
        if let Some(ord) = ordinal_word(low) {
            let next_tok = tokens.get(i + 1).ok_or_else(|| debug.clone())?;
            if let Some(wd) = weekday_from_name(next_tok) {
                if debug_mode {
                    let wname = core::str::from_utf8(next_tok).unwrap_or("Day");
                    debug.push(format!("parsed day part: {wname} (day ordinal={ord} number={wd})").into_bytes());
                }
                day_part = Some((ord, wd, if debug_mode { next_tok.clone() } else { Vec::new() }));
                i += 2;
                continue;
            }
            if let Some((unit, mult)) = rel_unit_from_name(next_tok) {
                apply_rel_unit(&mut rel, unit, ord * mult, &mut has_rel_date, &mut has_rel_time);
                push_rel_debug(debug_mode, &mut debug, &rel);
                i += 2;
                continue;
            }
            return Err(debug);
        }

        // Standalone weekday: `Sun`, `Monday`
        if let Some(wd) = weekday_from_name(tok) {
            if debug_mode {
                let wname = core::str::from_utf8(tok).unwrap_or("Day");
                debug.push(format!("parsed day part: {wname} (day ordinal=0 number={wd})").into_bytes());
            }
            day_part = Some((0, wd, if debug_mode { tok.clone() } else { Vec::new() }));
            i += 1;
            continue;
        }

        // Month name: `Nov 10 1996`, `Apr 11`, `May-23-2003`
        if let Some(m) = month_from_name(tok) {
            if i + 1 < tokens.len() {
                if let Some(d) = parse_i64_digits(&tokens[i + 1]) {
                    month = m;
                    day = d;
                    has_date = true;
                    i += 2;
                    let mut got_year_after = false;
                    if i < tokens.len()
                        && tokens[i].len() >= 2
                        && tokens[i].iter().all(|b| b.is_ascii_digit())
                        && !tokens
                            .get(i + 1)
                            .is_some_and(|nt| rel_unit_from_name(nt).is_some())
                    {
                        let yv = parse_i64_digits(&tokens[i]).ok_or_else(|| debug.clone())?;
                        year = normalize_year(yv, &mut raw_year_val, &mut raw_year_adjusted);
                        year_seen = true;
                        got_year_after = true;
                        i += 1;
                    }
                    let shown_year = if got_year_after { year } else { now_year };
                    dbg_push!(debug_mode, debug, format!("parsed date part: (Y-M-D) {shown_year:04}-{month:02}-{day:02}").into_bytes());
                    continue;
                }
            }
            return Err(debug);
        }

        // `Month-DD-YYYY` (e.g. `May-23-2003`)
        if tok.contains(&b'-') && tok[0].is_ascii_alphabetic() {
            let parts: Vec<&[u8]> = tok.split(|&b| b == b'-').collect();
            if parts.len() == 3 {
                if let (Some(m), Some(d), Some(yv)) = (
                    month_from_name(parts[0]),
                    parse_i64_digits(parts[1]),
                    parse_i64_digits(parts[2]),
                ) {
                    month = m;
                    day = d;
                    year = normalize_year(yv, &mut raw_year_val, &mut raw_year_adjusted);
                    has_date = true;
                    year_seen = true;
                    dbg_push!(debug_mode, debug, format!("parsed date part: (Y-M-D) {year:04}-{month:02}-{day:02}").into_bytes());
                    i += 1;
                    continue;
                }
            }
        }

        // ISO date `[CC]YY-MM-DD`
        if tok.contains(&b'-') && tok[0].is_ascii_digit() {
            let parts: Vec<&[u8]> = tok.split(|&b| b == b'-').collect();
            if parts.len() == 3 {
                if let (Some(yv), Some(m), Some(d)) = (
                    parse_i64_digits(parts[0]),
                    parse_i64_digits(parts[1]),
                    parse_i64_digits(parts[2]),
                ) {
                    month = m;
                    day = d;
                    year = normalize_year(yv, &mut raw_year_val, &mut raw_year_adjusted);
                    let raw_disp = yv;
                    has_date = true;
                    year_seen = true;
                    dbg_push!(debug_mode, debug, format!("parsed date part: (Y-M-D) {raw_disp:04}-{month:02}-{day:02}").into_bytes());
                    i += 1;
                    continue;
                }
            }
        }

        // Slash date `MM/DD[/[CC]YY]`
        if tok.contains(&b'/') {
            let parts: Vec<&[u8]> = tok.split(|&b| b == b'/').collect();
            if parts.len() == 2 || parts.len() == 3 {
                let m = parse_i64_digits(parts[0]).ok_or_else(|| debug.clone())?;
                let d = parse_i64_digits(parts[1]).ok_or_else(|| debug.clone())?;
                let mut raw_disp = year;
                if parts.len() == 3 {
                    let yv = parse_i64_digits(parts[2]).ok_or_else(|| debug.clone())?;
                    raw_disp = yv;
                    year = normalize_year(yv, &mut raw_year_val, &mut raw_year_adjusted);
                    year_seen = true;
                }
                month = m;
                day = d;
                has_date = true;
                dbg_push!(debug_mode, debug, format!("parsed date part: (Y-M-D) {raw_disp:04}-{month:02}-{day:02}").into_bytes());
                i += 1;
                continue;
            }
            return Err(debug);
        }

        // European dot date `DD.MM.[YYYY]`
        if tok.contains(&b'.') && !tok.contains(&b':') {
            let mut stripped = tok.as_slice();
            let trailing_dot = stripped.ends_with(b".");
            if trailing_dot {
                stripped = &stripped[..stripped.len() - 1];
            }
            let parts: Vec<&[u8]> = stripped.split(|&b| b == b'.').collect();
            if parts.len() == 2 && trailing_dot {
                let d = parse_i64_digits(parts[0]).ok_or_else(|| debug.clone())?;
                let m = parse_i64_digits(parts[1]).ok_or_else(|| debug.clone())?;
                day = d;
                month = m;
                has_date = true;
                dbg_push!(debug_mode, debug, format!("parsed date part: (Y-M-D) {year:04}-{month:02}-{day:02}").into_bytes());
                i += 1;
                continue;
            } else if parts.len() == 3 && !trailing_dot {
                let d = parse_i64_digits(parts[0]).ok_or_else(|| debug.clone())?;
                let m = parse_i64_digits(parts[1]).ok_or_else(|| debug.clone())?;
                let yv = parse_i64_digits(parts[2]).ok_or_else(|| debug.clone())?;
                day = d;
                month = m;
                year = normalize_year(yv, &mut raw_year_val, &mut raw_year_adjusted);
                has_date = true;
                year_seen = true;
                dbg_push!(debug_mode, debug, format!("parsed date part: (Y-M-D) {yv:04}-{month:02}-{day:02}").into_bytes());
                i += 1;
                continue;
            }
        }

        // Time `HH:MM[:SS[.FRAC]]`
        if tok.contains(&b':') {
            let parts: Vec<&[u8]> = tok.split(|&b| b == b':').collect();
            if !(2..=3).contains(&parts.len()) {
                return Err(debug);
            }
            let th = parse_i64_digits(parts[0]).ok_or_else(|| debug.clone())?;
            let tm = parse_i64_digits(parts[1]).ok_or_else(|| debug.clone())?;
            let (ts, tns) = if parts.len() == 3 {
                if let Some(dot) = parts[2].iter().position(|&b| b == b'.' || b == b',') {
                    let s = parse_i64_digits(&parts[2][..dot]).ok_or_else(|| debug.clone())?;
                    let ns = parse_frac_ns(&parts[2][dot + 1..]).ok_or_else(|| debug.clone())?;
                    (s, ns)
                } else {
                    (parse_i64_digits(parts[2]).ok_or_else(|| debug.clone())?, 0)
                }
            } else {
                (0, 0)
            };
            hh = th;
            mm = tm;
            ss = ts;
            nsec = tns;
            if ss == 60 {
                ss = 59;
                leap_sec_extra = 1;
            }
            has_time = true;
            i += 1;
            if let Some(ampm) = tokens.get(i) {
                if ampm.eq_ignore_ascii_case(b"am") || ampm.eq_ignore_ascii_case(b"a.m.") {
                    if hh == 12 {
                        hh = 0;
                    }
                    i += 1;
                } else if ampm.eq_ignore_ascii_case(b"pm") || ampm.eq_ignore_ascii_case(b"p.m.") {
                    if hh < 12 {
                        hh += 12;
                    }
                    i += 1;
                }
            }
            dbg_push!(debug_mode, debug, format!("parsed time part: {hh:02}:{mm:02}:{ss:02}").into_bytes());
            continue;
        }

        // Day followed by month name: `19 Jan 1997`
        if tok.iter().all(|b| b.is_ascii_digit()) {
            if let Some(m) = tokens.get(i + 1).and_then(|t| month_from_name(t)) {
                let d = parse_i64_digits(tok).ok_or_else(|| debug.clone())?;
                day = d;
                month = m;
                has_date = true;
                i += 2;
                let mut shown_y = year;
                if let Some(ytok) = tokens.get(i) {
                    if ytok.iter().all(|b| b.is_ascii_digit()) && !ytok.contains(&b':') {
                        let yv = parse_i64_digits(ytok).ok_or_else(|| debug.clone())?;
                        shown_y = yv;
                        year = normalize_year(yv, &mut raw_year_val, &mut raw_year_adjusted);
                        year_seen = true;
                        i += 1;
                    }
                }
                dbg_push!(debug_mode, debug, format!("parsed date part: (Y-M-D) {shown_y:04}-{month:02}-{day:02}").into_bytes());
                continue;
            }
        }

        // Lone pure number: `20130101` (YYYYMMDD), `000909` (YYMMDD), `2011` (year), `1` / `3` (hour)
        if tok.iter().all(|b| b.is_ascii_digit()) {
            match tok.len() {
                8 if !has_date => {
                    let yv = parse_i64_digits(&tok[0..4]).ok_or_else(|| debug.clone())?;
                    let mv = parse_i64_digits(&tok[4..6]).ok_or_else(|| debug.clone())?;
                    let dv = parse_i64_digits(&tok[6..8]).ok_or_else(|| debug.clone())?;
                    year = yv;
                    month = mv;
                    day = dv;
                    has_date = true;
                    year_seen = true;
                    dbg_push!(debug_mode, debug, format!("parsed number part: (Y-M-D) {year:04}-{month:02}-{day:02}").into_bytes());
                    i += 1;
                    continue;
                }
                6 if !has_date => {
                    let yv = parse_i64_digits(&tok[0..2]).ok_or_else(|| debug.clone())?;
                    let mv = parse_i64_digits(&tok[2..4]).ok_or_else(|| debug.clone())?;
                    let dv = parse_i64_digits(&tok[4..6]).ok_or_else(|| debug.clone())?;
                    year = normalize_year(yv, &mut raw_year_val, &mut raw_year_adjusted);
                    month = mv;
                    day = dv;
                    has_date = true;
                    year_seen = true;
                    dbg_push!(debug_mode, debug, format!("parsed number part: (Y-M-D) {year:04}-{month:02}-{day:02}").into_bytes());
                    i += 1;
                    continue;
                }
                4 if !has_time && !year_seen && has_date => {
                    let yv = parse_i64_digits(tok).ok_or_else(|| debug.clone())?;
                    year = yv;
                    year_seen = true;
                    dbg_push!(debug_mode, debug, format!("parsed number part: year: {year:04}").into_bytes());
                    i += 1;
                    continue;
                }
                4 if has_time && !year_seen => {
                    let yv = parse_i64_digits(tok).ok_or_else(|| debug.clone())?;
                    year = yv;
                    year_seen = true;
                    dbg_push!(debug_mode, debug, format!("parsed number part: year: {year:04}").into_bytes());
                    i += 1;
                    continue;
                }
                1 | 2 if !has_time => {
                    let mut hv = parse_i64_digits(tok).ok_or_else(|| debug.clone())?;
                    if let Some(ampm) = tokens.get(i + 1) {
                        if ampm.eq_ignore_ascii_case(b"am") || ampm.eq_ignore_ascii_case(b"a.m.") {
                            if hv == 12 {
                                hv = 0;
                            }
                            i += 1;
                        } else if ampm.eq_ignore_ascii_case(b"pm") || ampm.eq_ignore_ascii_case(b"p.m.") {
                            if hv < 12 {
                                hv += 12;
                            }
                            i += 1;
                        }
                    }
                    if hv > 23 {
                        return Err(debug);
                    }
                    hh = hv;
                    mm = 0;
                    ss = 0;
                    nsec = 0;
                    has_time = true;
                    dbg_push!(debug_mode, debug, format!("parsed time part: {hh:02}:{mm:02}:{ss:02}").into_bytes());
                    i += 1;
                    continue;
                }
                4 if !has_date && !has_time => {
                    let yv = parse_i64_digits(tok).ok_or_else(|| debug.clone())?;
                    year = yv;
                    month = 1;
                    day = 1;
                    has_date = true;
                    year_seen = true;
                    dbg_push!(debug_mode, debug, format!("parsed number part: (Y-M-D) {year:04}-01-01").into_bytes());
                    i += 1;
                    continue;
                }
                _ => return Err(debug),
            }
        }

        // Zone word (`UTC`, `UTC-05`, `EST`, `EDT`, `B`, `Z`, ...)
        if let Some(zt) = zone_from_word(tok) {
            if zone_tok.is_some() {
                return Err(debug);
            }
            if debug_mode {
                match &zt {
                    ZoneToken::Offset(off) => {
                        let tag = format_utc_offset_tag(*off);
                        let s = core::str::from_utf8(&tag).unwrap_or("+00");
                        pending_zone_debug = Some(format!("parsed zone part: UTC{s}").into_bytes());
                    }
                    ZoneToken::LocalDst(dst) => {
                        let d = i32::from(*dst);
                        debug.push(format!("parsed local_zone part: isdst={d}").into_bytes());
                    }
                }
            }
            zone_tok = Some(zt);
            i += 1;
            continue;
        }

        return Err(debug);
    }

    if let Some(zdbg) = pending_zone_debug.take() {
        dbg_push!(debug_mode, debug, zdbg);
    }

    // `input timezone:` line matching Gnulib parse-datetime
    if debug_mode {
        if let Some(ref inline_spec) = inline_tz_opt {
            let s = core::str::from_utf8(inline_spec).unwrap_or("");
            debug.push(format!("input timezone: TZ=\"{s}\" in date string").into_bytes());
        } else if let Some(ZoneToken::Offset(off)) = zone_tok {
            let tag = format_utc_offset_tag(off);
            let s = core::str::from_utf8(&tag).unwrap_or("+00");
            debug.push(format!("input timezone: parsed date/time string ({s})").into_bytes());
        } else if let Some(ZoneToken::LocalDst(dst)) = zone_tok {
            let spec_s = core::str::from_utf8(&active_tz.raw_spec).unwrap_or("UTC0");
            if dst {
                debug.push(format!("input timezone: TZ=\"{spec_s}\" environment value, dst").into_bytes());
            } else {
                debug.push(format!("input timezone: TZ=\"{spec_s}\" environment value").into_bytes());
            }
        } else if active_tz.raw_spec == b"UTC0" || active_tz.raw_spec == b"UTC" {
            debug.push(b"input timezone: TZ=\"UTC0\" environment value or -u".to_vec());
        } else {
            let spec_s = core::str::from_utf8(&active_tz.raw_spec).unwrap_or("UTC0");
            debug.push(format!("input timezone: TZ=\"{spec_s}\" environment value").into_bytes());
        }

        if raw_year_adjusted {
            debug.push(format!("warning: adjusting year value {raw_year_val} to {year}").into_bytes());
        }
        if has_time {
            debug.push(format!("using specified time as starting value: '{hh:02}:{mm:02}:{ss:02}'").into_bytes());
        } else {
            debug.push(b"warning: using midnight as starting time: 00:00:00".to_vec());
        }
        if let Some((_, _, ref wword)) = day_part {
            if has_date || year_seen {
                let wname = core::str::from_utf8(wword).unwrap_or("Day");
                debug.push(format!("warning: day ({wname}) ignored when explicit dates are given").into_bytes());
            }
        }
    }

    // Apply weekday if no explicit date given
    if !has_date && !year_seen {
        if let Some((ord, wd, _)) = day_part {
            let mut delta = (wd - now_wday).rem_euclid(7);
            if ord > 0 {
                if delta == 0 {
                    delta = 7 * ord;
                } else {
                    delta += 7 * (ord - 1);
                }
            } else if ord < 0 {
                delta = if delta == 0 {
                    7 * ord
                } else {
                    delta - 7 * (-ord)
                };
            }
            let base = days_from_civil(now_year, now_month, now_day) + delta;
            let (ny, nm, nd) = civil_from_days(base);
            year = ny;
            month = nm;
            day = nd;
        }
    }

    // If ONLY relative adjustments given (no explicit date, time, weekday, zone, or `now`), use `now` date & time as base
    if !has_date && !year_seen && !has_time && day_part.is_none() && zone_tok.is_none() && !saw_now {
        if has_rel_time || has_rel_date {
            hh = now_hh;
            mm = now_mm;
            ss = now_ss;
            nsec = now_nsec;
        }
    }

    // Calendar and tm_year range validation before relative month/year adjustment
    if i32::try_from(year - 1900).is_err()
        || !(1..=12).contains(&month)
        || day < 1
        || day > days_in_month(year, month)
    {
        push_invalid_datetime_debug(debug_mode, &mut debug, year, month, day, hh, mm, ss);
        return Err(debug);
    }
    if !(0..=23).contains(&hh) || !(0..=59).contains(&mm) || !(0..=59).contains(&ss) {
        push_invalid_datetime_debug(debug_mode, &mut debug, year, month, day, hh, mm, ss);
        return Err(debug);
    }

    // Check starting instant for nonexistent DST gap before printing starting date/time
    let start_local_sec = days_from_civil(year, month, day) * 86_400 + hh * 3600 + mm * 60 + ss + leap_sec_extra;
    let start_dst_info: Option<(i32, bool)> = match zone_tok {
        Some(ZoneToken::Offset(_)) => None,
        Some(ZoneToken::LocalDst(dst_hint)) => {
            let (_, off, isd, _) = active_tz.local_to_utc(start_local_sec, Some(dst_hint)).map_err(|()| {
                push_invalid_datetime_debug(debug_mode, &mut debug, year, month, day, hh, mm, ss);
                debug.clone()
            })?;
            Some((off, isd))
        }
        None => {
            let (_, off, isd, _) = active_tz.local_to_utc(start_local_sec, None).map_err(|()| {
                push_invalid_datetime_debug(debug_mode, &mut debug, year, month, day, hh, mm, ss);
                debug.clone()
            })?;
            Some((off, isd))
        }
    };

    let zone_suffix = if debug_mode {
        match zone_tok {
            Some(ZoneToken::Offset(off)) => {
                let tag = format_utc_offset_tag(off);
                let s = core::str::from_utf8(&tag).unwrap_or("+00");
                format!(" TZ={s}")
            }
            _ => alloc::string::String::new(),
        }
    } else {
        alloc::string::String::new()
    };
    dbg_push!(
        debug_mode,
        debug,
        format!("starting date/time: '(Y-M-D) {year:04}-{month:02}-{day:02} {hh:02}:{mm:02}:{ss:02}{zone_suffix}'")
            .into_bytes()
    );

    // Apply year, month, and day relative adjustments directly in civil calendar
    let has_date_adj = rel.years != 0 || rel.months != 0 || rel.days != 0;
    let mut adj_y = year;
    let mut adj_m = month;
    let mut adj_d = day;
    let mut adj_hh = hh;
    let mut adj_mm = mm;
    let mut adj_ss = ss;
    let mut shifted_ym: Option<(i64, i64, i64, i64, i64, i64)> = None;

    if has_date_adj {
        if rel.days != 0 && hh != 12 {
            dbg_push!(debug_mode, debug, b"warning: when adding relative days, it is recommended to specify noon".to_vec());
        }
        if rel.years != 0 || rel.months != 0 {
            dbg_push!(
                debug_mode,
                debug,
                b"warning: when adding relative months/years, it is recommended to specify the 15th of the months".to_vec()
            );
            let total_months = adj_y * 12 + (adj_m - 1) + rel.years * 12 + rel.months;
            adj_y = total_months.div_euclid(12);
            adj_m = total_months.rem_euclid(12) + 1;
            let dim = days_in_month(adj_y, adj_m);
            if adj_d > dim {
                let raw_d = adj_d;
                let extra = adj_d - dim;
                let base = days_from_civil(adj_y, adj_m, dim) + extra;
                let (ny, nm, nd) = civil_from_days(base);
                shifted_ym = Some((adj_y, adj_m, raw_d, ny, nm, nd));
                adj_y = ny;
                adj_m = nm;
                adj_d = nd;
            }
        }
        if rel.days != 0 {
            let final_days = days_from_civil(adj_y, adj_m, adj_d) + rel.days;
            let (ny, nm, nd) = civil_from_days(final_days);
            adj_y = ny;
            adj_m = nm;
            adj_d = nd;
        }
    }

    let local_sec = days_from_civil(adj_y, adj_m, adj_d) * 86_400 + adj_hh * 3600 + adj_mm * 60 + adj_ss + leap_sec_extra;

    let mut utc_sec = match zone_tok {
        Some(ZoneToken::Offset(off)) => local_sec - i64::from(off),
        Some(ZoneToken::LocalDst(dst_hint)) => {
            let (mut u, mut after_off, mut after_dst, _) = active_tz
                .local_to_utc(local_sec, if has_date_adj { Some(dst_hint) } else { Some(dst_hint) })
                .map_err(|()| {
                    push_invalid_datetime_debug(debug_mode, &mut debug, adj_y, adj_m, adj_d, adj_hh, adj_mm, adj_ss);
                    debug.clone()
                })?;
            if has_date_adj {
                if let Some((start_off, start_dst)) = start_dst_info {
                    if start_dst != after_dst {
                        u += i64::from(after_off - start_off);
                        let (eff_off, eff_dst, _) = active_tz.resolve_utc(u);
                        after_off = eff_off;
                        after_dst = eff_dst;
                        let eff_local = u + i64::from(after_off);
                        let (ny, nm, nd) = civil_from_days(eff_local.div_euclid(86_400));
                        let tod = eff_local.rem_euclid(86_400);
                        if let Some((ay, am, ad, _, _, _)) = shifted_ym {
                            shifted_ym = Some((ay, am, ad, ny, nm, nd));
                        } else if (ny, nm, nd) != (adj_y, adj_m, adj_d) {
                            shifted_ym = Some((adj_y, adj_m, adj_d, ny, nm, nd));
                        }
                        adj_y = ny;
                        adj_m = nm;
                        adj_d = nd;
                        adj_hh = tod / 3600;
                        adj_mm = (tod % 3600) / 60;
                        adj_ss = tod % 60;
                    }
                    let _ = after_dst;
                }
            }
            u
        }
        None => {
            if !has_date && !year_seen && !has_time && day_part.is_none() && (saw_now || has_rel_time) {
                now_sec + (local_sec - now_local)
            } else {
                active_tz.local_to_utc(local_sec, None).map_err(|()| {
                    push_invalid_datetime_debug(debug_mode, &mut debug, adj_y, adj_m, adj_d, adj_hh, adj_mm, adj_ss);
                    debug.clone()
                })?.0
            }
        }
    };

    if debug_mode && has_date_adj {
        debug.push(
            format!(
                "after date adjustment ({:+} years, {:+} months, {:+} days),",
                rel.years, rel.months, rel.days
            )
            .into_bytes(),
        );
        debug.push(
            format!(
                "    new date/time = '(Y-M-D) {adj_y:04}-{adj_m:02}-{adj_d:02} {adj_hh:02}:{adj_mm:02}:{adj_ss:02}{zone_suffix}'"
            )
            .into_bytes(),
        );
        if let Some((_, start_dst)) = start_dst_info {
            let (_, end_dst, _) = active_tz.resolve_utc(utc_sec);
            if start_dst != end_dst {
                debug.push(b"warning: daylight saving time changed after date adjustment".to_vec());
            }
        }
        if let Some((ay, am, ad, ny, nm, nd)) = shifted_ym {
            debug.push(b"warning: month/year adjustment resulted in shifted dates:".to_vec());
            debug.push(format!("     adjusted Y M D: {ay:04} {am:02} {ad:02}").into_bytes());
            debug.push(format!("   normalized Y M D: {ny:04} {nm:02} {nd:02}").into_bytes());
        }
    }

    dbg_push!(
        debug_mode,
        debug,
        format!(
            "'(Y-M-D) {adj_y:04}-{adj_m:02}-{adj_d:02} {adj_hh:02}:{adj_mm:02}:{adj_ss:02}{zone_suffix}' = {utc_sec} epoch-seconds"
        )
        .into_bytes()
    );

    let has_time_adj = rel.hours != 0 || rel.minutes != 0 || rel.seconds != 0 || rel.ns != 0;
    utc_sec = utc_sec
        .checked_add(rel.hours * 3600)
        .and_then(|v| v.checked_add(rel.minutes * 60))
        .and_then(|v| v.checked_add(rel.seconds))
        .ok_or_else(|| debug.clone())?;
    let total_ns = nsec + rel.ns;
    let extra_s = total_ns.div_euclid(1_000_000_000);
    let norm_ns = total_ns.rem_euclid(1_000_000_000);
    utc_sec = utc_sec.checked_add(extra_s).ok_or_else(|| debug.clone())?;

    if debug_mode && has_time_adj {
        debug.push(
            format!(
                "after time adjustment ({:+} hours, {:+} minutes, {:+} seconds, {:+} ns),",
                rel.hours, rel.minutes, rel.seconds, rel.ns
            )
            .into_bytes(),
        );
        debug.push(format!("    new time = {utc_sec} epoch-seconds").into_bytes());
    }

    push_final_debug(debug_mode, &mut debug, utc_sec, norm_ns, &active_tz, zone_tok.as_ref());

    let is_now = saw_now
        && !has_date
        && !year_seen
        && !has_time
        && day_part.is_none()
        && zone_tok.is_none()
        && !has_rel_date
        && !has_rel_time;

    Ok(ParsedDateTime {
        sec: utc_sec,
        nsec: norm_ns,
        is_now,
        debug_lines: debug,
    })
}

fn normalize_year(yv: i64, raw_val: &mut i64, adjusted: &mut bool) -> i64 {
    if yv < 100 {
        *raw_val = yv;
        *adjusted = true;
        if yv < 69 { 2000 + yv } else { 1900 + yv }
    } else {
        yv
    }
}

fn apply_rel_unit(
    rel: &mut RelAdjust,
    unit: RelUnit,
    qty: i64,
    has_rel_date: &mut bool,
    has_rel_time: &mut bool,
) {
    match unit {
        RelUnit::Year => {
            rel.years += qty;
            *has_rel_date = true;
        }
        RelUnit::Month => {
            rel.months += qty;
            *has_rel_date = true;
        }
        RelUnit::Week => {
            rel.days += qty * 7;
            *has_rel_date = true;
        }
        RelUnit::Day => {
            rel.days += qty;
            *has_rel_date = true;
        }
        RelUnit::Hour => {
            rel.hours += qty;
            *has_rel_time = true;
        }
        RelUnit::Minute => {
            rel.minutes += qty;
            *has_rel_time = true;
        }
        RelUnit::Second => {
            rel.seconds += qty;
            *has_rel_time = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_date_rejects_epochs_outside_linux_tm_year() {
        for zone in [b"EST5".as_slice(), b"EST5EDT,M3.2.0,M11.1.0"] {
            let tz = TzRule::from_env_or_zoneinfo(zone, None);
            for epoch in [b"@-9223372036854775808.0".as_slice(), b"@9223372036854775807"] {
                assert!(parse_gnu_datetime(epoch, 0, 0, &tz, &mut |_| None).is_err());
            }
        }
    }

    #[test]
    fn epoch_fraction_rounds_down_at_nanosecond_precision() {
        assert_eq!(parse_epoch_seconds(b"-1.25"), Some((-2, 750_000_000)));
        assert_eq!(parse_epoch_seconds(b"-0.0000000001"), Some((-1, 999_999_999)));
        assert_eq!(parse_epoch_seconds(b"-0.9999999999"), Some((-1, 0)));
        assert_eq!(parse_epoch_seconds(b"+1.0000000001"), Some((1, 0)));
        assert_eq!(parse_epoch_seconds(b"-9223372036854775808.0"), Some((i64::MIN, 0)));
        assert_eq!(parse_epoch_seconds(b"-9223372036854775808.1"), None);
        assert_eq!(parse_epoch_seconds(b"1.bad"), None);
    }

    #[test]
    fn parses_posix_tz_and_gnu_dates() {
        let mut no_loader = |_: &[u8]| None;
        let utc = TzRule::utc();
        let p = parse_gnu_datetime(b"2004-01-16 12:00 +0000", 0, 0, &utc, &mut no_loader).unwrap();
        assert_eq!(p.sec, 1_074_254_400);

        let leap = parse_gnu_datetime(b"02/29/1996 1 year", 0, 0, &utc, &mut no_loader).unwrap();
        assert_eq!(civil_from_days(leap.sec.div_euclid(86_400)), (1997, 3, 1));

        let pst = load_tz_rule(b"PST8PDT,M4.1.0,M10.5.0", &mut no_loader);
        let r3 = parse_gnu_datetime(b"2006-04-23 21 days ago", 0, 0, &pst, &mut no_loader).unwrap();
        let (off, _, _) = pst.resolve_utc(r3.sec);
        assert_eq!(
            civil_from_days((r3.sec + i64::from(off)).div_euclid(86_400)),
            (2006, 4, 2)
        );

        let mtz = parse_gnu_datetime(b"09:00B", 0, 0, &utc, &mut no_loader).unwrap();
        assert_eq!(mtz.sec.rem_euclid(86_400), 7 * 3600);
    }
}
