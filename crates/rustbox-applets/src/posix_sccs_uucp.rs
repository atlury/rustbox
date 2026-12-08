// SPDX-License-Identifier: GPL-3.0-or-later

//! POSIX.1-2024 SCCS (`admin`, `delta`, `get`, `prs`, `rmdel`, `sact`, `sccs`,
//! `unget`, `val`, `what`) and UUCP (`uucp`, `uustat`, `uux`) utilities.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::diag::format_error;
use rustbox_core::passwd::{
    lookup_passwd_by_name, lookup_passwd_by_uid, user_groups_from_etc_group,
};
use rustbox_core::text_diff::{DiffOp, diff_by, diff_change_hunks, split_lines_no_eol};
use rustbox_core::utmp::unix_to_ymd_hms_utc;
use rustbox_sys::{FileKind, Sys};

use crate::common::{emit_stderr, finish_stdout, read_all_stdin, write_stdout_checked};

const SOH: u8 = 0x01;

// ---------------------------------------------------------------------------
// Generic byte / path / sys helpers
// ---------------------------------------------------------------------------

fn emit_diag(sys: &mut dyn Sys, program_name: &[u8], errno: Option<i32>, msg: &[u8]) {
    let formatted = format_error(program_name, errno, msg);
    emit_stderr(sys, &formatted);
}

fn basename_bytes(path: &[u8]) -> &[u8] {
    let trimmed = if path.len() > 1 {
        let mut end = path.len();
        while end > 1 && path[end - 1] == b'/' {
            end -= 1;
        }
        &path[..end]
    } else {
        path
    };
    trimmed.rsplit(|&b| b == b'/').next().unwrap_or(trimmed)
}

fn dirname_bytes(path: &[u8]) -> &[u8] {
    match path.iter().rposition(|&b| b == b'/') {
        Some(0) => b"/",
        Some(pos) => &path[..pos],
        None => b"",
    }
}

fn join_path(dir: &[u8], leaf: &[u8]) -> Vec<u8> {
    if dir.is_empty() {
        return leaf.to_vec();
    }
    let mut out = Vec::with_capacity(dir.len() + 1 + leaf.len());
    out.extend_from_slice(dir);
    if !dir.ends_with(b"/") {
        out.push(b'/');
    }
    out.extend_from_slice(leaf);
    out
}

fn trim_ascii_ws(mut s: &[u8]) -> &[u8] {
    while let Some(&b) = s.first() {
        if b == b' ' || b == b'\t' || b == b'\r' || b == b'\n' {
            s = &s[1..];
        } else {
            break;
        }
    }
    while let Some(&b) = s.last() {
        if b == b' ' || b == b'\t' || b == b'\r' || b == b'\n' {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

fn parse_u32_ascii(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() {
        return None;
    }
    let mut val = 0u32;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
    }
    Some(val)
}

fn parse_u16_ascii(bytes: &[u8]) -> Option<u16> {
    let v = parse_u32_ascii(bytes)?;
    u16::try_from(v).ok()
}

fn parse_i64_ascii(bytes: &[u8]) -> Option<i64> {
    if bytes.is_empty() {
        return None;
    }
    let (neg, rest) = if bytes[0] == b'-' {
        (true, &bytes[1..])
    } else {
        (false, bytes)
    };
    if rest.is_empty() {
        return None;
    }
    let mut val = 0i64;
    for &b in rest {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val.checked_mul(10)?.checked_add(i64::from(b - b'0'))?;
    }
    if neg { val.checked_neg() } else { Some(val) }
}

fn write_all_file_mode(
    sys: &mut dyn Sys,
    path: &[u8],
    data: &[u8],
    mode: u32,
    excl: bool,
) -> Result<(), i32> {
    let fd = sys.open_create_mode(path, mode & 0o777, true, excl)?;
    let mut offset = 0usize;
    while offset < data.len() {
        let end = (offset + 65536).min(data.len());
        if let Err(e) = sys.write_fd(fd, &data[offset..end]) {
            let _ = sys.close_fd(fd);
            return Err(e);
        }
        offset = end;
    }
    let _ = sys.close_fd(fd);
    let _ = sys.chmod_path(path, mode & 0o777);
    Ok(())
}

fn mkdir_p(sys: &mut dyn Sys, path: &[u8], mode: u32) -> Result<(), i32> {
    if path.is_empty() || path == b"/" {
        return Ok(());
    }
    if let Ok(st) = sys.stat(path, true) {
        if (st.mode & 0o170000) == 0o040000 {
            return Ok(());
        }
        return Err(20);
    }
    let parent = dirname_bytes(path);
    if !parent.is_empty() && parent != path {
        mkdir_p(sys, parent, mode)?;
    }
    match sys.mkdir(path, mode) {
        Ok(()) => Ok(()),
        Err(17) => Ok(()),
        Err(e) => Err(e),
    }
}

fn current_login(sys: &dyn Sys) -> Vec<u8> {
    let uid = sys.geteuid();
    if let Ok(passwd) = sys.read_file(b"/etc/passwd") {
        if let Some(rec) = lookup_passwd_by_uid(&passwd, uid) {
            return rec.name.to_vec();
        }
    }
    if let Some(v) = sys.env_var(b"LOGNAME").filter(|v| !v.is_empty()) {
        return v;
    }
    if let Some(v) = sys.env_var(b"USER").filter(|v| !v.is_empty()) {
        return v;
    }
    format!("{uid}").into_bytes()
}

fn current_user_gids(sys: &dyn Sys, login: &[u8]) -> Vec<u32> {
    let gid = sys.getegid();
    if let Ok(passwd) = sys.read_file(b"/etc/passwd") {
        if let Some(rec) = lookup_passwd_by_name(&passwd, login) {
            if let Ok(group) = sys.read_file(b"/etc/group") {
                return user_groups_from_etc_group(&group, login, rec.gid);
            }
            return vec![rec.gid];
        }
    }
    let mut out = vec![gid];
    if let Ok(groups) = sys.getgroups() {
        for g in groups {
            if !out.contains(&g) {
                out.push(g);
            }
        }
    }
    out
}

fn current_ymd_hms(sys: &dyn Sys) -> (i64, u8, u8, u8, u8, u8) {
    let sec = sys.clock_realtime_sec().unwrap_or(0);
    unix_to_ymd_hms_utc(sec)
}

fn format_sccs_date(year: i64, month: u8, day: u8) -> Vec<u8> {
    let yy = year.rem_euclid(100);
    format!("{yy:02}/{month:02}/{day:02}").into_bytes()
}

fn format_sccs_time(hh: u8, mm: u8, ss: u8) -> Vec<u8> {
    format!("{hh:02}:{mm:02}:{ss:02}").into_bytes()
}

// ---------------------------------------------------------------------------
// SCCS Date/Time & Cutoff
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct SccsTimestamp {
    year: u16, // full 4-digit year (1969..=2068)
    month: u8,
    day: u8,
    hour: u8,
    min: u8,
    sec: u8,
}

fn expand_two_digit_year(yy: u16) -> u16 {
    if yy >= 69 { 1900 + yy } else { 2000 + yy }
}

impl SccsTimestamp {
    fn from_sccs_strings(date: &[u8], time: &[u8]) -> Option<Self> {
        let mut dp = date.split(|&b| b == b'/');
        let yy = parse_u16_ascii(dp.next()?)?;
        let mm = parse_u16_ascii(dp.next()?)?;
        let dd = parse_u16_ascii(dp.next()?)?;
        if dp.next().is_some() || mm > 12 || dd > 31 {
            return None;
        }
        let mut tp = time.split(|&b| b == b':');
        let hh = parse_u16_ascii(tp.next()?)?;
        let mi = parse_u16_ascii(tp.next()?)?;
        let ss = parse_u16_ascii(tp.next()?)?;
        if tp.next().is_some() || hh > 23 || mi > 59 || ss > 59 {
            return None;
        }
        Some(Self {
            year: expand_two_digit_year(yy),
            month: mm as u8,
            day: dd as u8,
            hour: hh as u8,
            min: mi as u8,
            sec: ss as u8,
        })
    }

    fn from_cutoff(spec: &[u8]) -> Option<Self> {
        // Strip optional non-digit separators if any, or require pairs of digits:
        // YY[MM[DD[HH[MM[SS]]]]]
        let mut digits = Vec::with_capacity(12);
        for &b in spec {
            if b.is_ascii_digit() {
                digits.push(b - b'0');
            } else if b == b'/' || b == b':' || b == b'-' || b == b' ' {
                continue;
            } else {
                return None;
            }
        }
        if digits.len() < 2 || digits.len() > 12 || digits.len() % 2 != 0 {
            return None;
        }
        let pair = |idx: usize| -> Option<u8> {
            if idx + 1 < digits.len() {
                Some(digits[idx] * 10 + digits[idx + 1])
            } else {
                None
            }
        };
        let yy = u16::from(pair(0)?);
        let month = pair(2).unwrap_or(12);
        let day = pair(4).unwrap_or(31);
        let hour = pair(6).unwrap_or(23);
        let min = pair(8).unwrap_or(59);
        let sec = pair(10).unwrap_or(59);
        if month == 0 || month > 12 || day == 0 || day > 31 || hour > 23 || min > 59 || sec > 59 {
            return None;
        }
        Some(Self {
            year: expand_two_digit_year(yy),
            month,
            day,
            hour,
            min,
            sec,
        })
    }
}

// ---------------------------------------------------------------------------
// SCCS SID Model
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Sid {
    rel: u16,
    lev: u16,
    br: u16,
    seq: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SidKind {
    Rel(u16),
    Trunk(u16, u16),
    Branch(u16, u16, u16),
    FullBranch(u16, u16, u16, u16),
}

impl Sid {
    fn parse_exact(s: &[u8]) -> Option<Self> {
        match SidKind::parse(s)? {
            SidKind::Trunk(r, l) => Some(Self { rel: r, lev: l, br: 0, seq: 0 }),
            SidKind::FullBranch(r, l, b, sq) => Some(Self { rel: r, lev: l, br: b, seq: sq }),
            _ => None,
        }
    }

    fn is_trunk(self) -> bool {
        self.br == 0 && self.seq == 0
    }

    fn format_bytes(self) -> Vec<u8> {
        if self.is_trunk() {
            format!("{}.{}", self.rel, self.lev).into_bytes()
        } else {
            format!("{}.{}.{}.{}", self.rel, self.lev, self.br, self.seq).into_bytes()
        }
    }
}

impl SidKind {
    fn parse(s: &[u8]) -> Option<Self> {
        if s.is_empty() {
            return None;
        }
        let mut parts = [0u16; 4];
        let mut count = 0usize;
        for seg in s.split(|&b| b == b'.') {
            if count >= 4 {
                return None;
            }
            let val = parse_u16_ascii(seg)?;
            if val == 0 || val > 9999 {
                return None;
            }
            parts[count] = val;
            count += 1;
        }
        match count {
            1 => Some(Self::Rel(parts[0])),
            2 => Some(Self::Trunk(parts[0], parts[1])),
            3 => Some(Self::Branch(parts[0], parts[1], parts[2])),
            4 => Some(Self::FullBranch(parts[0], parts[1], parts[2], parts[3])),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// SCCS `s.` File Data Model, Parser, Serializer, Checksum
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct DeltaEntry {
    inserted: u32,
    deleted: u32,
    unchanged: u32,
    dtype: u8, // b'D' or b'R'
    sid: Sid,
    date: Vec<u8>, // YY/MM/DD
    time: Vec<u8>, // HH:MM:SS
    pgmr: Vec<u8>,
    seqno: u32,
    pred_seqno: u32,
    included: Vec<u32>,
    excluded: Vec<u32>,
    ignored: Vec<u32>,
    mrs: Vec<Vec<u8>>,
    comments: Vec<Vec<u8>>,
}

impl DeltaEntry {
    fn timestamp(&self) -> Option<SccsTimestamp> {
        SccsTimestamp::from_sccs_strings(&self.date, &self.time)
    }
}

#[derive(Clone, Debug)]
struct SccsFlag {
    key: u8,
    val: Option<Vec<u8>>,
}

#[derive(Clone, Debug)]
enum BodyLine {
    Insert(u32),
    Delete(u32),
    End(u32),
    Text(Vec<u8>),
}

#[derive(Clone, Debug)]
struct SccsFile {
    stored_checksum: u16,
    deltas: Vec<DeltaEntry>,
    users: Vec<Vec<u8>>,
    flags: Vec<SccsFlag>,
    comments_text: Vec<Vec<u8>>,
    body: Vec<BodyLine>,
}

fn compute_sccs_checksum(after_header: &[u8]) -> u16 {
    let mut sum: u16 = 0;
    for &b in after_header {
        sum = sum.wrapping_add(u16::from(b));
    }
    sum
}

fn parse_seq_list(s: &[u8]) -> Result<Vec<u32>, ()> {
    let mut out = Vec::new();
    for tok in trim_ascii_ws(s).split(|&b| b == b' ' || b == b'\t') {
        if tok.is_empty() {
            continue;
        }
        let n = parse_u32_ascii(tok).ok_or(())?;
        out.push(n);
    }
    Ok(out)
}

impl SccsFile {
    fn parse(raw: &[u8]) -> Result<Self, &'static [u8]> {
        let Some(first_nl) = raw.iter().position(|&b| b == b'\n') else {
            return Err(b"corrupted SCCS file: missing header");
        };
        let header = &raw[..first_nl];
        let header = header.strip_suffix(b"\r").unwrap_or(header);
        if header.len() != 7 || header[0] != SOH || header[1] != b'h' {
            return Err(b"not an SCCS file");
        }
        let stored_checksum = parse_u16_ascii(&header[2..7])
            .ok_or(&b"corrupted SCCS file: invalid checksum"[..])?;

        let rest = &raw[first_nl + 1..];
        let computed = compute_sccs_checksum(rest);
        if computed != stored_checksum {
            return Err(b"corrupted SCCS file: checksum mismatch");
        }

        let lines: Vec<&[u8]> = split_lines_no_eol(rest).0;
        let mut idx = 0usize;
        let mut deltas = Vec::new();

        // Parse delta table: entries start with \x01s
        while idx < lines.len() {
            let line = lines[idx];
            if line.len() >= 2 && line[0] == SOH && line[1] == b's' {
                let stats_part = trim_ascii_ws(&line[2..]);
                let mut sp = stats_part.split(|&b| b == b'/');
                let ins = sp
                    .next()
                    .and_then(parse_u32_ascii)
                    .ok_or(&b"corrupted SCCS file: bad stats"[..])?;
                let del = sp
                    .next()
                    .and_then(parse_u32_ascii)
                    .ok_or(&b"corrupted SCCS file: bad stats"[..])?;
                let unc = sp
                    .next()
                    .and_then(parse_u32_ascii)
                    .ok_or(&b"corrupted SCCS file: bad stats"[..])?;
                if sp.next().is_some() {
                    return Err(b"corrupted SCCS file: bad stats");
                }
                idx += 1;
                if idx >= lines.len() || lines[idx].len() < 2 || lines[idx][0] != SOH || lines[idx][1] != b'd' {
                    return Err(b"corrupted SCCS file: missing delta line");
                }
                let dline = trim_ascii_ws(&lines[idx][2..]);
                let parts: Vec<&[u8]> = dline
                    .split(|&b| b == b' ' || b == b'\t')
                    .filter(|p| !p.is_empty())
                    .collect();
                if parts.len() != 7 || parts[0].len() != 1 {
                    return Err(b"corrupted SCCS file: malformed delta line");
                }
                let dtype = parts[0][0];
                if dtype != b'D' && dtype != b'R' {
                    return Err(b"corrupted SCCS file: bad delta type");
                }
                let sid = Sid::parse_exact(parts[1])
                    .ok_or(&b"corrupted SCCS file: bad delta SID"[..])?;
                let date = parts[2].to_vec();
                let time = parts[3].to_vec();
                let pgmr = parts[4].to_vec();
                let seqno = parse_u32_ascii(parts[5])
                    .ok_or(&b"corrupted SCCS file: bad seqno"[..])?;
                let pred_seqno = parse_u32_ascii(parts[6])
                    .ok_or(&b"corrupted SCCS file: bad pred_seqno"[..])?;
                idx += 1;

                let mut included = Vec::new();
                let mut excluded = Vec::new();
                let mut ignored = Vec::new();
                let mut mrs = Vec::new();
                let mut comments = Vec::new();
                let mut saw_end = false;

                while idx < lines.len() {
                    let l = lines[idx];
                    if l.len() >= 2 && l[0] == SOH {
                        match l[1] {
                            b'i' => {
                                included.extend(
                                    parse_seq_list(&l[2..])
                                        .map_err(|()| &b"corrupted SCCS file: bad include list"[..])?,
                                );
                            }
                            b'x' => {
                                excluded.extend(
                                    parse_seq_list(&l[2..])
                                        .map_err(|()| &b"corrupted SCCS file: bad exclude list"[..])?,
                                );
                            }
                            b'g' => {
                                ignored.extend(
                                    parse_seq_list(&l[2..])
                                        .map_err(|()| &b"corrupted SCCS file: bad ignore list"[..])?,
                                );
                            }
                            b'm' => {
                                let mr = l.get(2..).unwrap_or(b"");
                                let mr = mr.strip_prefix(b" ").unwrap_or(mr);
                                mrs.push(mr.to_vec());
                            }
                            b'c' => {
                                let c = l.get(2..).unwrap_or(b"");
                                let c = c.strip_prefix(b" ").unwrap_or(c);
                                comments.push(c.to_vec());
                            }
                            b'e' => {
                                saw_end = true;
                                idx += 1;
                                break;
                            }
                            _ => return Err(b"corrupted SCCS file: unexpected control in delta"),
                        }
                        idx += 1;
                    } else {
                        return Err(b"corrupted SCCS file: missing delta end");
                    }
                }
                if !saw_end {
                    return Err(b"corrupted SCCS file: unterminated delta entry");
                }
                deltas.push(DeltaEntry {
                    inserted: ins,
                    deleted: del,
                    unchanged: unc,
                    dtype,
                    sid,
                    date,
                    time,
                    pgmr,
                    seqno,
                    pred_seqno,
                    included,
                    excluded,
                    ignored,
                    mrs,
                    comments,
                });
            } else {
                break;
            }
        }

        // Parse user list section (\x01u ... \x01U)
        let mut users = Vec::new();
        if idx < lines.len() && lines[idx] == [SOH, b'u'] {
            idx += 1;
            let mut closed = false;
            while idx < lines.len() {
                let l = lines[idx];
                idx += 1;
                if l == [SOH, b'U'] {
                    closed = true;
                    break;
                }
                users.push(l.to_vec());
            }
            if !closed {
                return Err(b"corrupted SCCS file: unterminated user section");
            }
        } else {
            return Err(b"corrupted SCCS file: missing user section");
        }

        // Parse flags (\x01f ...)
        let mut flags = Vec::new();
        while idx < lines.len() && lines[idx].len() >= 2 && lines[idx][0] == SOH && lines[idx][1] == b'f' {
            let l = lines[idx];
            idx += 1;
            let rest_f = l.get(2..).unwrap_or(b"");
            let rest_f = rest_f.strip_prefix(b" ").unwrap_or(rest_f);
            if rest_f.is_empty() {
                return Err(b"corrupted SCCS file: empty flag");
            }
            let key = rest_f[0];
            let val = if rest_f.len() > 1 {
                let v = &rest_f[1..];
                let v = v.strip_prefix(b" ").unwrap_or(v);
                Some(v.to_vec())
            } else {
                None
            };
            flags.push(SccsFlag { key, val });
        }

        // Parse descriptive text (\x01t ... \x01T)
        let mut comments_text = Vec::new();
        if idx < lines.len() && lines[idx] == [SOH, b't'] {
            idx += 1;
            let mut closed = false;
            while idx < lines.len() {
                let l = lines[idx];
                idx += 1;
                if l == [SOH, b'T'] {
                    closed = true;
                    break;
                }
                comments_text.push(l.to_vec());
            }
            if !closed {
                return Err(b"corrupted SCCS file: unterminated text section");
            }
        } else {
            return Err(b"corrupted SCCS file: missing text section");
        }

        // Parse body weave
        let mut body = Vec::new();
        while idx < lines.len() {
            let l = lines[idx];
            idx += 1;
            if !l.is_empty() && l[0] == SOH {
                if l.len() < 2 {
                    return Err(b"corrupted SCCS file: invalid body control");
                }
                let seq = parse_u32_ascii(trim_ascii_ws(&l[2..]))
                    .ok_or(&b"corrupted SCCS file: bad body seqno"[..])?;
                match l[1] {
                    b'I' => body.push(BodyLine::Insert(seq)),
                    b'D' => body.push(BodyLine::Delete(seq)),
                    b'E' => body.push(BodyLine::End(seq)),
                    _ => return Err(b"corrupted SCCS file: unknown body control"),
                }
            } else {
                body.push(BodyLine::Text(l.to_vec()));
            }
        }

        Ok(Self {
            stored_checksum,
            deltas,
            users,
            flags,
            comments_text,
            body,
        })
    }

    fn serialize_body_after_header(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for d in &self.deltas {
            out.extend_from_slice(
                format!("\x01s {:05}/{:05}/{:05}\n", d.inserted, d.deleted, d.unchanged)
                    .as_bytes(),
            );
            out.push(SOH);
            out.extend_from_slice(b"d ");
            out.push(d.dtype);
            out.push(b' ');
            out.extend_from_slice(&d.sid.format_bytes());
            out.push(b' ');
            out.extend_from_slice(&d.date);
            out.push(b' ');
            out.extend_from_slice(&d.time);
            out.push(b' ');
            out.extend_from_slice(&d.pgmr);
            out.extend_from_slice(format!(" {} {}\n", d.seqno, d.pred_seqno).as_bytes());
            if !d.included.is_empty() {
                out.extend_from_slice(b"\x01i");
                for &s in &d.included {
                    out.extend_from_slice(format!(" {s}").as_bytes());
                }
                out.push(b'\n');
            }
            if !d.excluded.is_empty() {
                out.extend_from_slice(b"\x01x");
                for &s in &d.excluded {
                    out.extend_from_slice(format!(" {s}").as_bytes());
                }
                out.push(b'\n');
            }
            if !d.ignored.is_empty() {
                out.extend_from_slice(b"\x01g");
                for &s in &d.ignored {
                    out.extend_from_slice(format!(" {s}").as_bytes());
                }
                out.push(b'\n');
            }
            for mr in &d.mrs {
                out.extend_from_slice(b"\x01m ");
                out.extend_from_slice(mr);
                out.push(b'\n');
            }
            for c in &d.comments {
                out.extend_from_slice(b"\x01c ");
                out.extend_from_slice(c);
                out.push(b'\n');
            }
            out.extend_from_slice(b"\x01e\n");
        }
        out.extend_from_slice(b"\x01u\n");
        for u in &self.users {
            out.extend_from_slice(u);
            out.push(b'\n');
        }
        out.extend_from_slice(b"\x01U\n");
        for f in &self.flags {
            out.extend_from_slice(b"\x01f ");
            out.push(f.key);
            if let Some(v) = &f.val {
                out.push(b' ');
                out.extend_from_slice(v);
            }
            out.push(b'\n');
        }
        out.extend_from_slice(b"\x01t\n");
        for t in &self.comments_text {
            out.extend_from_slice(t);
            out.push(b'\n');
        }
        out.extend_from_slice(b"\x01T\n");
        for bl in &self.body {
            match bl {
                BodyLine::Insert(seq) => {
                    out.extend_from_slice(format!("\x01I {seq}\n").as_bytes());
                }
                BodyLine::Delete(seq) => {
                    out.extend_from_slice(format!("\x01D {seq}\n").as_bytes());
                }
                BodyLine::End(seq) => {
                    out.extend_from_slice(format!("\x01E {seq}\n").as_bytes());
                }
                BodyLine::Text(t) => {
                    out.extend_from_slice(t);
                    out.push(b'\n');
                }
            }
        }
        out
    }

    fn serialize(&mut self) -> Vec<u8> {
        let rest = self.serialize_body_after_header();
        let sum = compute_sccs_checksum(&rest);
        self.stored_checksum = sum;
        let mut out = Vec::with_capacity(8 + rest.len());
        out.extend_from_slice(format!("\x01h{sum:05}\n").as_bytes());
        out.extend_from_slice(&rest);
        out
    }

    fn get_flag(&self, key: u8) -> Option<&SccsFlag> {
        self.flags.iter().find(|f| f.key == key)
    }

    fn set_flag(&mut self, key: u8, val: Option<Vec<u8>>) {
        if let Some(f) = self.flags.iter_mut().find(|f| f.key == key) {
            f.val = val;
        } else {
            self.flags.push(SccsFlag { key, val });
        }
    }

    fn remove_flag(&mut self, key: u8) -> bool {
        let before = self.flags.len();
        self.flags.retain(|f| f.key != key);
        self.flags.len() != before
    }

    fn max_seqno(&self) -> u32 {
        self.deltas.iter().map(|d| d.seqno).max().unwrap_or(0)
    }

    fn find_by_seq(&self, seqno: u32) -> Option<&DeltaEntry> {
        self.deltas.iter().find(|d| d.seqno == seqno)
    }

    fn active_deltas(&self) -> Vec<&DeltaEntry> {
        self.deltas.iter().filter(|d| d.dtype == b'D').collect()
    }

    fn find_active_by_sid(&self, sid: Sid) -> Option<&DeltaEntry> {
        self.deltas.iter().find(|d| d.dtype == b'D' && d.sid == sid)
    }

    fn module_name<'a>(&'a self, s_path: &'a [u8]) -> &'a [u8] {
        if let Some(f) = self.get_flag(b'm') {
            if let Some(v) = &f.val {
                return v.as_slice();
            }
        }
        gfile_basename(s_path)
    }

    fn type_flag(&self) -> &[u8] {
        self.get_flag(b't')
            .and_then(|f| f.val.as_deref())
            .unwrap_or(b"")
    }

    fn floor_rel(&self) -> u16 {
        self.get_flag(b'f')
            .and_then(|f| f.val.as_deref())
            .and_then(parse_u16_ascii)
            .unwrap_or(1)
    }

    fn ceiling_rel(&self) -> u16 {
        self.get_flag(b'c')
            .and_then(|f| f.val.as_deref())
            .and_then(parse_u16_ascii)
            .unwrap_or(9999)
    }

    fn is_release_locked(&self, rel: u16) -> bool {
        let Some(f) = self.get_flag(b'l') else {
            return false;
        };
        let Some(val) = &f.val else {
            return false;
        };
        if trim_ascii_ws(val) == b"a" {
            return true;
        }
        for tok in val.split(|&b| b == b',' || b == b' ') {
            let tok = trim_ascii_ws(tok);
            if tok == b"a" {
                return true;
            }
            if let Some(r) = parse_u16_ascii(tok) {
                if r == rel {
                    return true;
                }
            }
        }
        false
    }

    fn user_authorized(&self, sys: &dyn Sys, login: &[u8]) -> bool {
        if self.users.is_empty() {
            return true;
        }
        let gids = current_user_gids(sys, login);
        let matches_entry = |entry: &[u8]| -> bool {
            if entry == login {
                return true;
            }
            if let Some(g) = parse_u32_ascii(entry) {
                return gids.contains(&g);
            }
            false
        };

        let mut has_positive = false;
        let mut allowed_positive = false;
        for u in &self.users {
            if let Some(denied) = u.strip_prefix(b"!") {
                if matches_entry(denied) {
                    return false;
                }
            } else {
                has_positive = true;
                if matches_entry(u) {
                    allowed_positive = true;
                }
            }
        }
        if has_positive {
            allowed_positive
        } else {
            true
        }
    }
}

// ---------------------------------------------------------------------------
// SCCS Path & Lock Helpers (`s.`, `p.`, `x.`, `z.`, `l.`, g-file)
// ---------------------------------------------------------------------------

fn is_s_file_name(path: &[u8]) -> bool {
    let base = basename_bytes(path);
    base.starts_with(b"s.") && base.len() > 2
}

fn gfile_basename(s_path: &[u8]) -> &[u8] {
    let base = basename_bytes(s_path);
    base.strip_prefix(b"s.").unwrap_or(base)
}

fn sccs_aux_path(s_path: &[u8], prefix: u8) -> Vec<u8> {
    let dir = dirname_bytes(s_path);
    let gbase = gfile_basename(s_path);
    let mut name = Vec::with_capacity(2 + gbase.len());
    name.push(prefix);
    name.push(b'.');
    name.extend_from_slice(gbase);
    join_path(dir, &name)
}

fn acquire_z_lock(sys: &mut dyn Sys, s_path: &[u8]) -> Result<Vec<u8>, i32> {
    let z_path = sccs_aux_path(s_path, b'z');
    let fd = sys.open_create_mode(&z_path, 0o444, true, true)?;
    let pid_bytes = format!("{}\n", sys.getpid()).into_bytes();
    let _ = sys.write_fd(fd, &pid_bytes);
    let _ = sys.close_fd(fd);
    Ok(z_path)
}

fn release_z_lock(sys: &mut dyn Sys, z_path: &[u8]) {
    let _ = sys.unlink(z_path);
}

fn write_s_file_atomic(
    sys: &mut dyn Sys,
    s_path: &[u8],
    sfile: &mut SccsFile,
) -> Result<(), i32> {
    let bytes = sfile.serialize();
    let x_path = sccs_aux_path(s_path, b'x');
    write_all_file_mode(sys, &x_path, &bytes, 0o444, false)?;
    if let Err(e) = sys.rename_noreplace(&x_path, s_path, false) {
        let _ = sys.unlink(&x_path);
        return Err(e);
    }
    let _ = sys.chmod_path(s_path, 0o444);
    Ok(())
}

/// Expand SCCS file operands (single `-` from stdin, directories, or explicit paths).
fn expand_sccs_operands(
    operands: &[&[u8]],
    sys: &mut dyn Sys,
) -> Result<(Vec<Vec<u8>>, bool), i32> {
    let mut raw_ops: Vec<Vec<u8>> = Vec::new();
    let mut from_stdin = false;
    if operands.len() == 1 && operands[0] == b"-" {
        from_stdin = true;
        let data = read_all_stdin(sys)?;
        for line in split_lines_no_eol(&data).0 {
            let trimmed = trim_ascii_ws(line);
            if !trimmed.is_empty() {
                raw_ops.push(trimmed.to_vec());
            }
        }
    } else {
        for &op in operands {
            raw_ops.push(op.to_vec());
        }
    }

    let mut out = Vec::new();
    let mut multi = from_stdin || raw_ops.len() > 1;
    for op in raw_ops {
        let is_dir = sys.lstat_kind(&op) == Ok(FileKind::Dir)
            || sys
                .stat(&op, true)
                .map(|st| (st.mode & 0o170000) == 0o040000)
                .unwrap_or(false);
        if is_dir {
            multi = true;
            if let Ok(mut entries) = sys.read_dir(&op) {
                entries.sort_by(|a, b| a.0.cmp(&b.0));
                for (name, _) in entries {
                    if name.starts_with(b"s.") && name.len() > 2 {
                        let p = join_path(&op, &name);
                        if sys.read_file(&p).is_ok() {
                            out.push(p);
                        }
                    }
                }
            }
        } else if from_stdin {
            if is_s_file_name(&op) && sys.read_file(&op).is_ok() {
                out.push(op);
            }
        } else {
            out.push(op);
        }
    }
    Ok((out, multi))
}

// ---------------------------------------------------------------------------
// `p.` File Parsing & Serialization
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct PEntry {
    old_sid: Sid,
    new_sid: Sid,
    login: Vec<u8>,
    date: Vec<u8>,
    time: Vec<u8>,
    inc_raw: Option<Vec<u8>>,
    exc_raw: Option<Vec<u8>>,
}

impl PEntry {
    fn parse_line(line: &[u8]) -> Option<Self> {
        let parts: Vec<&[u8]> = line
            .split(|&b| b == b' ')
            .filter(|p| !p.is_empty())
            .collect();
        if parts.len() < 5 {
            return None;
        }
        let old_sid = Sid::parse_exact(parts[0])?;
        let new_sid = Sid::parse_exact(parts[1])?;
        let login = parts[2].to_vec();
        let date = parts[3].to_vec();
        let time = parts[4].to_vec();
        let mut inc_raw = None;
        let mut exc_raw = None;
        for &p in &parts[5..] {
            if let Some(rest) = p.strip_prefix(b"-i") {
                inc_raw = Some(rest.to_vec());
            } else if let Some(rest) = p.strip_prefix(b"-x") {
                exc_raw = Some(rest.to_vec());
            }
        }
        Some(Self {
            old_sid,
            new_sid,
            login,
            date,
            time,
            inc_raw,
            exc_raw,
        })
    }

    fn format_line(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&self.old_sid.format_bytes());
        out.push(b' ');
        out.extend_from_slice(&self.new_sid.format_bytes());
        out.push(b' ');
        out.extend_from_slice(&self.login);
        out.push(b' ');
        out.extend_from_slice(&self.date);
        out.push(b' ');
        out.extend_from_slice(&self.time);
        if let Some(inc) = &self.inc_raw {
            out.extend_from_slice(b" -i");
            out.extend_from_slice(inc);
        }
        if let Some(exc) = &self.exc_raw {
            out.extend_from_slice(b" -x");
            out.extend_from_slice(exc);
        }
        out
    }
}

fn read_pfile(sys: &dyn Sys, p_path: &[u8]) -> Result<Vec<PEntry>, &'static [u8]> {
    let Ok(bytes) = sys.read_file(p_path) else {
        return Ok(Vec::new());
    };
    let mut entries = Vec::new();
    for line in split_lines_no_eol(&bytes).0 {
        let trimmed = trim_ascii_ws(line);
        if trimmed.is_empty() {
            continue;
        }
        let ent = PEntry::parse_line(trimmed).ok_or(&b"corrupted p-file"[..])?;
        entries.push(ent);
    }
    Ok(entries)
}

fn write_pfile(sys: &mut dyn Sys, p_path: &[u8], entries: &[PEntry]) -> Result<(), i32> {
    if entries.is_empty() {
        match sys.unlink(p_path) {
            Ok(()) | Err(2) => return Ok(()),
            Err(e) => return Err(e),
        }
    }
    let mut buf = Vec::new();
    for e in entries {
        buf.extend_from_slice(&e.format_line());
        buf.push(b'\n');
    }
    write_all_file_mode(sys, p_path, &buf, 0o644, false)
}

// ---------------------------------------------------------------------------
// SID Resolution & Weave Reconstruction Engine
// ---------------------------------------------------------------------------

fn max_trunk_rel(deltas: &[&DeltaEntry]) -> Option<u16> {
    deltas.iter().filter(|d| d.sid.is_trunk()).map(|d| d.sid.rel).max()
}

fn max_rel_any(deltas: &[&DeltaEntry]) -> Option<u16> {
    deltas.iter().map(|d| d.sid.rel).max()
}

fn max_level_in_rel(deltas: &[&DeltaEntry], rel: u16) -> Option<u16> {
    deltas
        .iter()
        .filter(|d| d.sid.is_trunk() && d.sid.rel == rel)
        .map(|d| d.sid.lev)
        .max()
}

fn max_branch_at(deltas: &[&DeltaEntry], p_entries: &[PEntry], rel: u16, lev: u16) -> u16 {
    let from_s = deltas
        .iter()
        .filter(|d| d.sid.rel == rel && d.sid.lev == lev && d.sid.br > 0)
        .map(|d| d.sid.br)
        .max()
        .unwrap_or(0);
    let from_p = p_entries
        .iter()
        .filter(|p| p.new_sid.rel == rel && p.new_sid.lev == lev && p.new_sid.br > 0)
        .map(|p| p.new_sid.br)
        .max()
        .unwrap_or(0);
    from_s.max(from_p)
}

fn max_seq_in_branch(deltas: &[&DeltaEntry], rel: u16, lev: u16, br: u16) -> Option<u16> {
    deltas
        .iter()
        .filter(|d| d.sid.rel == rel && d.sid.lev == lev && d.sid.br == br)
        .map(|d| d.sid.seq)
        .max()
}

fn has_trunk_successor(deltas: &[&DeltaEntry], rel: u16, lev: u16) -> bool {
    deltas
        .iter()
        .any(|d| d.sid.is_trunk() && (d.sid.rel > rel || (d.sid.rel == rel && d.sid.lev > lev)))
}

struct ResolvedGet {
    retrieved_seq: u32,
    retrieved_sid: Sid,
    new_sid: Sid,
}

fn resolve_get_target(
    sfile: &SccsFile,
    p_entries: &[PEntry],
    sid_arg: Option<&[u8]>,
    b_opt: bool,
    t_opt: bool,
    cutoff: Option<SccsTimestamp>,
) -> Result<ResolvedGet, &'static [u8]> {
    let eligible: Vec<&DeltaEntry> = sfile
        .deltas
        .iter()
        .filter(|d| {
            if d.dtype != b'D' {
                return false;
            }
            if let Some(cut) = cutoff {
                if let Some(ts) = d.timestamp() {
                    return ts <= cut;
                }
            }
            true
        })
        .collect();

    if eligible.is_empty() {
        return Err(b"no delta satisfies selection criteria");
    }

    let has_b_flag = sfile.get_flag(b'b').is_some();
    let effective_sid_bytes: Option<Vec<u8>> = if let Some(s) = sid_arg {
        Some(s.to_vec())
    } else {
        sfile.get_flag(b'd').and_then(|f| f.val.clone())
    };

    let all_active = sfile.active_deltas();
    let mr = max_trunk_rel(&eligible).or_else(|| max_rel_any(&eligible))
        .ok_or(&b"nonexistent SID"[..])?;

    let find_exact = |sid: Sid| -> Option<&DeltaEntry> {
        eligible.iter().copied().find(|d| d.sid == sid)
    };

    let top_matching = |kind: Option<SidKind>| -> Option<&DeltaEntry> {
        eligible
            .iter()
            .copied()
            .filter(|d| match kind {
                None => true,
                Some(SidKind::Rel(r)) => d.sid.rel == r,
                Some(SidKind::Trunk(r, l)) => d.sid.rel == r && d.sid.lev == l,
                Some(SidKind::Branch(r, l, b)) => d.sid.rel == r && d.sid.lev == l && d.sid.br == b,
                Some(SidKind::FullBranch(r, l, b, s)) => d.sid == Sid { rel: r, lev: l, br: b, seq: s },
            })
            .max_by_key(|d| d.seqno)
    };

    if t_opt {
        let kind = match effective_sid_bytes.as_deref() {
            Some(b) => Some(SidKind::parse(b).ok_or(&b"invalid SID"[..])?),
            None => None,
        };
        if let Some(d) = top_matching(kind) {
            let mb = max_branch_at(&all_active, p_entries, d.sid.rel, d.sid.lev);
            let use_b = b_opt && has_b_flag;
            let new_sid = if d.sid.is_trunk() {
                if use_b || has_trunk_successor(&all_active, d.sid.rel, d.sid.lev) {
                    Sid { rel: d.sid.rel, lev: d.sid.lev, br: mb + 1, seq: 1 }
                } else {
                    Sid { rel: d.sid.rel, lev: d.sid.lev + 1, br: 0, seq: 0 }
                }
            } else {
                let ms = max_seq_in_branch(&all_active, d.sid.rel, d.sid.lev, d.sid.br).unwrap_or(d.sid.seq);
                if use_b || d.sid.seq < ms {
                    Sid { rel: d.sid.rel, lev: d.sid.lev, br: mb + 1, seq: 1 }
                } else {
                    Sid { rel: d.sid.rel, lev: d.sid.lev, br: d.sid.br, seq: d.sid.seq + 1 }
                }
            };
            return Ok(ResolvedGet {
                retrieved_seq: d.seqno,
                retrieved_sid: d.sid,
                new_sid,
            });
        }
    }

    let use_b = b_opt && has_b_flag;
    match effective_sid_bytes.as_deref() {
        None => {
            let ml = max_level_in_rel(&eligible, mr).ok_or(&b"nonexistent SID"[..])?;
            let d = find_exact(Sid { rel: mr, lev: ml, br: 0, seq: 0 })
                .ok_or(&b"nonexistent SID"[..])?;
            let new_sid = if use_b {
                let mb = max_branch_at(&all_active, p_entries, mr, ml);
                Sid { rel: mr, lev: ml, br: mb + 1, seq: 1 }
            } else {
                Sid { rel: mr, lev: ml + 1, br: 0, seq: 0 }
            };
            Ok(ResolvedGet { retrieved_seq: d.seqno, retrieved_sid: d.sid, new_sid })
        }
        Some(spec) => {
            let kind = SidKind::parse(spec).ok_or(&b"invalid SID"[..])?;
            match kind {
                SidKind::Rel(r) => {
                    if r > mr {
                        let ml = max_level_in_rel(&eligible, mr).ok_or(&b"nonexistent SID"[..])?;
                        let d = find_exact(Sid { rel: mr, lev: ml, br: 0, seq: 0 })
                            .ok_or(&b"nonexistent SID"[..])?;
                        let new_sid = if use_b {
                            let mb = max_branch_at(&all_active, p_entries, mr, ml);
                            Sid { rel: mr, lev: ml, br: mb + 1, seq: 1 }
                        } else {
                            Sid { rel: r, lev: 1, br: 0, seq: 0 }
                        };
                        Ok(ResolvedGet { retrieved_seq: d.seqno, retrieved_sid: d.sid, new_sid })
                    } else if r == mr {
                        let ml = max_level_in_rel(&eligible, r).ok_or(&b"nonexistent SID"[..])?;
                        let d = find_exact(Sid { rel: r, lev: ml, br: 0, seq: 0 })
                            .ok_or(&b"nonexistent SID"[..])?;
                        let new_sid = if use_b {
                            let mb = max_branch_at(&all_active, p_entries, r, ml);
                            Sid { rel: r, lev: ml, br: mb + 1, seq: 1 }
                        } else {
                            Sid { rel: r, lev: ml + 1, br: 0, seq: 0 }
                        };
                        Ok(ResolvedGet { retrieved_seq: d.seqno, retrieved_sid: d.sid, new_sid })
                    } else if let Some(ml) = max_level_in_rel(&eligible, r) {
                        let d = find_exact(Sid { rel: r, lev: ml, br: 0, seq: 0 })
                            .ok_or(&b"nonexistent SID"[..])?;
                        let mb = max_branch_at(&all_active, p_entries, r, ml);
                        let new_sid = Sid { rel: r, lev: ml, br: mb + 1, seq: 1 };
                        Ok(ResolvedGet { retrieved_seq: d.seqno, retrieved_sid: d.sid, new_sid })
                    } else {
                        let hr = eligible
                            .iter()
                            .filter(|d| d.sid.is_trunk() && d.sid.rel < r)
                            .map(|d| d.sid.rel)
                            .max()
                            .ok_or(&b"nonexistent SID"[..])?;
                        let ml = max_level_in_rel(&eligible, hr).ok_or(&b"nonexistent SID"[..])?;
                        let d = find_exact(Sid { rel: hr, lev: ml, br: 0, seq: 0 })
                            .ok_or(&b"nonexistent SID"[..])?;
                        let mb = max_branch_at(&all_active, p_entries, hr, ml);
                        let new_sid = Sid { rel: hr, lev: ml, br: mb + 1, seq: 1 };
                        Ok(ResolvedGet { retrieved_seq: d.seqno, retrieved_sid: d.sid, new_sid })
                    }
                }
                SidKind::Trunk(r, l) => {
                    let d = find_exact(Sid { rel: r, lev: l, br: 0, seq: 0 })
                        .ok_or(&b"nonexistent SID"[..])?;
                    let new_sid = if use_b || has_trunk_successor(&all_active, r, l) {
                        let mb = max_branch_at(&all_active, p_entries, r, l);
                        Sid { rel: r, lev: l, br: mb + 1, seq: 1 }
                    } else {
                        Sid { rel: r, lev: l + 1, br: 0, seq: 0 }
                    };
                    Ok(ResolvedGet { retrieved_seq: d.seqno, retrieved_sid: d.sid, new_sid })
                }
                SidKind::Branch(r, l, b) => {
                    let ms = max_seq_in_branch(&eligible, r, l, b)
                        .ok_or(&b"nonexistent SID"[..])?;
                    let d = find_exact(Sid { rel: r, lev: l, br: b, seq: ms })
                        .ok_or(&b"nonexistent SID"[..])?;
                    let new_sid = if use_b {
                        let mb = max_branch_at(&all_active, p_entries, r, l);
                        Sid { rel: r, lev: l, br: mb + 1, seq: 1 }
                    } else {
                        Sid { rel: r, lev: l, br: b, seq: ms + 1 }
                    };
                    Ok(ResolvedGet { retrieved_seq: d.seqno, retrieved_sid: d.sid, new_sid })
                }
                SidKind::FullBranch(r, l, b, s) => {
                    let d = find_exact(Sid { rel: r, lev: l, br: b, seq: s })
                        .ok_or(&b"nonexistent SID"[..])?;
                    let ms = max_seq_in_branch(&all_active, r, l, b).unwrap_or(s);
                    let new_sid = if use_b || s < ms {
                        let mb = max_branch_at(&all_active, p_entries, r, l);
                        Sid { rel: r, lev: l, br: mb + 1, seq: 1 }
                    } else {
                        Sid { rel: r, lev: l, br: b, seq: s + 1 }
                    };
                    Ok(ResolvedGet { retrieved_seq: d.seqno, retrieved_sid: d.sid, new_sid })
                }
            }
        }
    }
}

/// Resolve a delta list specification (`SID` or `SID-SID` comma-separated) to seqnos.
fn resolve_sid_range_list(
    sfile: &SccsFile,
    list_str: &[u8],
) -> Result<Vec<u32>, &'static [u8]> {
    let mut seqs = Vec::new();
    for item in list_str.split(|&b| b == b',') {
        let item = trim_ascii_ws(item);
        if item.is_empty() {
            continue;
        }
        if let Some(dash) = item.iter().position(|&b| b == b'-') {
            let a_str = trim_ascii_ws(&item[..dash]);
            let b_str = trim_ascii_ws(&item[dash + 1..]);
            let a_sid = resolve_single_sid_for_list(sfile, a_str)?;
            let b_sid = resolve_single_sid_for_list(sfile, b_str)?;
            // Walk from b_sid back to a_sid via pred_seqno
            let mut chain = Vec::new();
            let mut cur = Some(b_sid);
            let mut found_a = false;
            while let Some(seq) = cur {
                chain.push(seq);
                if seq == a_sid {
                    found_a = true;
                    break;
                }
                cur = sfile.find_by_seq(seq).and_then(|d| {
                    if d.pred_seqno == 0 { None } else { Some(d.pred_seqno) }
                });
            }
            if !found_a {
                return Err(b"first SID in range is not an ancestor of second SID");
            }
            for s in chain.into_iter().rev() {
                if !seqs.contains(&s) {
                    seqs.push(s);
                }
            }
        } else {
            let s = resolve_single_sid_for_list(sfile, item)?;
            if !seqs.contains(&s) {
                seqs.push(s);
            }
        }
    }
    Ok(seqs)
}

fn resolve_single_sid_for_list(sfile: &SccsFile, spec: &[u8]) -> Result<u32, &'static [u8]> {
    let res = resolve_get_target(sfile, &[], Some(spec), false, false, None)?;
    Ok(res.retrieved_seq)
}

#[derive(Clone, Debug)]
struct ReconstructedLine {
    text: Vec<u8>,
    inserter_seq: u32,
    body_idx: usize,
}

struct AppliedSet {
    applied: BTreeSet<u32>,
    included_sids: Vec<Sid>,
    excluded_sids: Vec<Sid>,
}

fn compute_applied_set(
    sfile: &SccsFile,
    target_seq: u32,
    cli_inc: &[u32],
    cli_exc: &[u32],
    cutoff: Option<SccsTimestamp>,
) -> AppliedSet {
    let mut applied = BTreeSet::new();
    let mut ignored = BTreeSet::new();
    let mut delta_inc = Vec::new();
    let mut delta_exc = Vec::new();

    let mut cur = Some(target_seq);
    let mut guard = 0usize;
    while let Some(seq) = cur {
        guard += 1;
        if guard > sfile.deltas.len() + 2 {
            break;
        }
        if let Some(d) = sfile.find_by_seq(seq) {
            let after_cutoff = cutoff
                .and_then(|c| d.timestamp().map(|t| t > c))
                .unwrap_or(false);
            if d.dtype == b'D' && !after_cutoff {
                applied.insert(seq);
            }
            for &ig in &d.ignored {
                ignored.insert(ig);
            }
            for &inc in &d.included {
                if !delta_inc.contains(&inc) {
                    delta_inc.push(inc);
                }
            }
            for &exc in &d.excluded {
                if !delta_exc.contains(&exc) {
                    delta_exc.push(exc);
                }
            }
            cur = if d.pred_seqno == 0 { None } else { Some(d.pred_seqno) };
        } else {
            break;
        }
    }

    for &seq in &ignored {
        applied.remove(&seq);
    }
    for &seq in &delta_inc {
        if !ignored.contains(&seq) {
            applied.insert(seq);
        }
    }
    for &seq in &delta_exc {
        applied.remove(&seq);
    }

    let mut included_sids = Vec::new();
    for &seq in cli_inc {
        if applied.insert(seq) {
            if let Some(d) = sfile.find_by_seq(seq) {
                included_sids.push(d.sid);
            }
        }
    }
    let mut excluded_sids = Vec::new();
    for &seq in cli_exc {
        if applied.remove(&seq) {
            if let Some(d) = sfile.find_by_seq(seq) {
                excluded_sids.push(d.sid);
            }
        }
    }

    AppliedSet {
        applied,
        included_sids,
        excluded_sids,
    }
}

fn reconstruct_body(sfile: &SccsFile, applied: &BTreeSet<u32>) -> Vec<ReconstructedLine> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum BlockKind {
        Insert,
        Delete,
    }

    let mut stack: Vec<(BlockKind, u32)> = Vec::new();
    let mut out = Vec::new();

    for (idx, bl) in sfile.body.iter().enumerate() {
        match bl {
            BodyLine::Insert(seq) => stack.push((BlockKind::Insert, *seq)),
            BodyLine::Delete(seq) => stack.push((BlockKind::Delete, *seq)),
            BodyLine::End(seq) => {
                if let Some(pos) = stack.iter().rposition(|&(_, s)| s == *seq) {
                    stack.remove(pos);
                }
            }
            BodyLine::Text(text) => {
                let mut ok = false;
                let mut inserter = 0u32;
                let mut all_inserts_applied = true;
                let mut any_delete_applied = false;
                for &(kind, seq) in &stack {
                    match kind {
                        BlockKind::Insert => {
                            if !applied.contains(&seq) {
                                all_inserts_applied = false;
                            } else {
                                inserter = seq;
                            }
                        }
                        BlockKind::Delete => {
                            if applied.contains(&seq) {
                                any_delete_applied = true;
                            }
                        }
                    }
                }
                if all_inserts_applied && !any_delete_applied && inserter > 0 {
                    ok = true;
                }
                if ok {
                    out.push(ReconstructedLine {
                        text: text.clone(),
                        inserter_seq: inserter,
                        body_idx: idx,
                    });
                }
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// SCCS Keyword Expansion (`get`)
// ---------------------------------------------------------------------------

struct KeywordCtx<'a> {
    mod_name: &'a [u8],
    sid: Sid,
    sid_bytes: Vec<u8>,
    cur_yy_mm_dd: Vec<u8>,
    cur_mm_dd_yy: Vec<u8>,
    cur_hh_mm_ss: Vec<u8>,
    delta_yy_mm_dd: Vec<u8>,
    delta_mm_dd_yy: Vec<u8>,
    delta_hh_mm_ss: Vec<u8>,
    type_val: &'a [u8],
    s_filename: &'a [u8],
    s_abspath: Vec<u8>,
    q_val: &'a [u8],
}

fn sccs_date_to_us_date(yy_mm_dd: &[u8]) -> Vec<u8> {
    let parts: Vec<&[u8]> = yy_mm_dd.split(|&b| b == b'/').collect();
    if parts.len() == 3 {
        let mut out = Vec::with_capacity(8);
        out.extend_from_slice(parts[1]);
        out.push(b'/');
        out.extend_from_slice(parts[2]);
        out.push(b'/');
        out.extend_from_slice(parts[0]);
        out
    } else {
        yy_mm_dd.to_vec()
    }
}

fn contains_any_keyword(lines: &[ReconstructedLine]) -> bool {
    for l in lines {
        let b = &l.text;
        let mut i = 0usize;
        while i + 2 < b.len() {
            if b[i] == b'%' && b[i + 2] == b'%' && matches!(
                b[i + 1],
                b'M' | b'I' | b'R' | b'L' | b'B' | b'S' | b'D' | b'H' | b'T'
                    | b'E' | b'G' | b'U' | b'Y' | b'F' | b'P' | b'Q' | b'C'
                    | b'Z' | b'W' | b'A'
            ) {
                return true;
            }
            i += 1;
        }
    }
    false
}

fn lines_contain_substr(lines: &[ReconstructedLine], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return contains_any_keyword(lines);
    }
    lines
        .iter()
        .any(|l| l.text.windows(needle.len()).any(|w| w == needle))
}

fn expand_keywords_line(line: &[u8], line_no: usize, ctx: &KeywordCtx<'_>) -> (Vec<u8>, bool) {
    let mut out = Vec::with_capacity(line.len());
    let mut found = false;
    let mut i = 0usize;
    while i < line.len() {
        if i + 2 < line.len() && line[i] == b'%' && line[i + 2] == b'%' {
            let key = line[i + 1];
            let matched = match key {
                b'M' => {
                    out.extend_from_slice(ctx.mod_name);
                    true
                }
                b'I' => {
                    out.extend_from_slice(&ctx.sid_bytes);
                    true
                }
                b'R' => {
                    out.extend_from_slice(format!("{}", ctx.sid.rel).as_bytes());
                    true
                }
                b'L' => {
                    out.extend_from_slice(format!("{}", ctx.sid.lev).as_bytes());
                    true
                }
                b'B' => {
                    out.extend_from_slice(format!("{}", ctx.sid.br).as_bytes());
                    true
                }
                b'S' => {
                    out.extend_from_slice(format!("{}", ctx.sid.seq).as_bytes());
                    true
                }
                b'D' => {
                    out.extend_from_slice(&ctx.cur_yy_mm_dd);
                    true
                }
                b'H' => {
                    out.extend_from_slice(&ctx.cur_mm_dd_yy);
                    true
                }
                b'T' => {
                    out.extend_from_slice(&ctx.cur_hh_mm_ss);
                    true
                }
                b'E' => {
                    out.extend_from_slice(&ctx.delta_yy_mm_dd);
                    true
                }
                b'G' => {
                    out.extend_from_slice(&ctx.delta_mm_dd_yy);
                    true
                }
                b'U' => {
                    out.extend_from_slice(&ctx.delta_hh_mm_ss);
                    true
                }
                b'Y' => {
                    out.extend_from_slice(ctx.type_val);
                    true
                }
                b'F' => {
                    out.extend_from_slice(ctx.s_filename);
                    true
                }
                b'P' => {
                    out.extend_from_slice(&ctx.s_abspath);
                    true
                }
                b'Q' => {
                    out.extend_from_slice(ctx.q_val);
                    true
                }
                b'C' => {
                    out.extend_from_slice(format!("{line_no}").as_bytes());
                    true
                }
                b'Z' => {
                    out.extend_from_slice(b"@(#)");
                    true
                }
                b'W' => {
                    out.extend_from_slice(b"@(#)");
                    out.extend_from_slice(ctx.mod_name);
                    out.push(b'\t');
                    out.extend_from_slice(&ctx.sid_bytes);
                    true
                }
                b'A' => {
                    out.extend_from_slice(b"@(#)");
                    out.extend_from_slice(ctx.type_val);
                    out.push(b' ');
                    out.extend_from_slice(ctx.mod_name);
                    out.push(b' ');
                    out.extend_from_slice(&ctx.sid_bytes);
                    out.extend_from_slice(b"@(#)");
                    true
                }
                _ => false,
            };
            if matched {
                found = true;
                i += 3;
                continue;
            }
        }
        out.push(line[i]);
        i += 1;
    }
    (out, found)
}

// ---------------------------------------------------------------------------
// 1. `admin`
// ---------------------------------------------------------------------------

struct AdminOpts<'a> {
    init_new: bool,
    init_file: Option<&'a [u8]>, // Some(b"") => stdin, Some(path) => file
    rel_spec: Option<&'a [u8]>,
    t_opt: Option<&'a [u8]>, // Some(b"") => remove / empty
    y_opt: Option<&'a [u8]>,
    m_opt: Option<&'a [u8]>,
    add_flags: Vec<(u8, Option<&'a [u8]>)>,
    del_flags: Vec<(u8, Option<&'a [u8]>)>,
    add_users: Vec<&'a [u8]>,
    del_users: Vec<&'a [u8]>,
    check_h: bool,
    recompute_z: bool,
}

fn parse_admin_flag_spec(arg: &[u8]) -> Option<(u8, Option<&[u8]>)> {
    if arg.is_empty() {
        return None;
    }
    let key = arg[0];
    let valid = matches!(
        key,
        b'b' | b'c' | b'd' | b'f' | b'i' | b'j' | b'l' | b'm' | b'n' | b'q' | b't' | b'v'
    );
    if !valid {
        return None;
    }
    let val = if arg.len() > 1 { Some(&arg[1..]) } else { None };
    Some((key, val))
}

fn parse_admin_args<'a>(
    program_name: &[u8],
    args: &'a [&'a [u8]],
    sys: &mut dyn Sys,
) -> Result<(AdminOpts<'a>, Vec<&'a [u8]>), i32> {
    let mut opts = AdminOpts {
        init_new: false,
        init_file: None,
        rel_spec: None,
        t_opt: None,
        y_opt: None,
        m_opt: None,
        add_flags: Vec::new(),
        del_flags: Vec::new(),
        add_users: Vec::new(),
        del_users: Vec::new(),
        check_h: false,
        recompute_z: false,
    };
    let mut operands: Vec<&'a [u8]> = Vec::new();
    let mut idx = 0usize;
    let mut end_opts = false;

    while idx < args.len() {
        let arg = args[idx];
        if !end_opts && arg == b"--" {
            end_opts = true;
            idx += 1;
            continue;
        }
        if !end_opts && arg.len() > 1 && arg[0] == b'-' {
            let mut j = 1usize;
            while j < arg.len() {
                let c = arg[j];
                match c {
                    b'n' => {
                        opts.init_new = true;
                        j += 1;
                    }
                    b'b' => {
                        opts.add_flags.push((b'b', None));
                        j += 1;
                    }
                    b'j' => {
                        opts.add_flags.push((b'j', None));
                        j += 1;
                    }
                    b'h' => {
                        opts.check_h = true;
                        j += 1;
                    }
                    b'z' => {
                        opts.recompute_z = true;
                        j += 1;
                    }
                    b'i' => {
                        opts.init_new = true;
                        opts.init_file = Some(&arg[j + 1..]);
                        break;
                    }
                    b't' => {
                        opts.t_opt = Some(&arg[j + 1..]);
                        break;
                    }
                    b'y' => {
                        opts.y_opt = Some(&arg[j + 1..]);
                        break;
                    }
                    b'm' => {
                        opts.m_opt = Some(&arg[j + 1..]);
                        break;
                    }
                    b'r' | b'f' | b'd' | b'a' | b'e' => {
                        let val = if j + 1 < arg.len() {
                            &arg[j + 1..]
                        } else {
                            idx += 1;
                            if idx >= args.len() {
                                let msg = format!("option requires an argument -- '{}'", c as char);
                                emit_diag(sys, program_name, None, msg.as_bytes());
                                return Err(1);
                            }
                            args[idx]
                        };
                        match c {
                            b'r' => opts.rel_spec = Some(val),
                            b'f' => {
                                let Some(parsed) = parse_admin_flag_spec(val) else {
                                    emit_diag(sys, program_name, None, b"unknown flag");
                                    return Err(1);
                                };
                                opts.add_flags.push(parsed);
                            }
                            b'd' => {
                                let Some(parsed) = parse_admin_flag_spec(val) else {
                                    emit_diag(sys, program_name, None, b"unknown flag");
                                    return Err(1);
                                };
                                opts.del_flags.push(parsed);
                            }
                            b'a' => opts.add_users.push(val),
                            b'e' => opts.del_users.push(val),
                            _ => {}
                        }
                        break;
                    }
                    _ => {
                        let msg = format!("invalid option -- '{}'", c as char);
                        emit_diag(sys, program_name, None, msg.as_bytes());
                        return Err(1);
                    }
                }
            }
        } else {
            operands.push(arg);
        }
        idx += 1;
    }
    Ok((opts, operands))
}

fn validate_mrs(
    sys: &mut dyn Sys,
    sfile: &SccsFile,
    s_path: &[u8],
    mr_opt: Option<&[u8]>,
) -> Result<Vec<Vec<u8>>, &'static [u8]> {
    let v_flag = sfile.get_flag(b'v');
    let Some(mr_raw) = mr_opt else {
        if v_flag.is_some() {
            return Err(b"missing MR numbers");
        }
        return Ok(Vec::new());
    };
    if v_flag.is_none() {
        return Err(b"MRs not allowed: v flag not set");
    }
    let mrs: Vec<Vec<u8>> = mr_raw
        .split(|&b| b == b' ' || b == b'\t' || b == b'\n')
        .filter(|s| !s.is_empty())
        .map(|s| s.to_vec())
        .collect();
    if let Some(vf) = v_flag {
        if let Some(pgm) = &vf.val {
            if !pgm.is_empty() {
                let mut argv: Vec<&[u8]> = Vec::with_capacity(2 + mrs.len());
                argv.push(pgm.as_slice());
                argv.push(s_path);
                for mr in &mrs {
                    argv.push(mr.as_slice());
                }
                match sys.fork_exec_stdio(pgm, &argv, None, None, false, false, None) {
                    Ok((0, _, _)) => {}
                    _ => return Err(b"invalid MRs"),
                }
            }
        }
    }
    Ok(mrs)
}

fn unlock_release_flag(sfile: &mut SccsFile, spec: Option<&[u8]>) {
    let Some(spec) = spec else {
        sfile.remove_flag(b'l');
        return;
    };
    let spec_t = trim_ascii_ws(spec);
    if spec_t.is_empty() || spec_t == b"a" {
        sfile.remove_flag(b'l');
        return;
    }
    let to_remove: Vec<u16> = spec_t
        .split(|&b| b == b',' || b == b' ')
        .filter_map(|s| parse_u16_ascii(trim_ascii_ws(s)))
        .collect();
    if let Some(f) = sfile.flags.iter_mut().find(|f| f.key == b'l') {
        if let Some(val) = &f.val {
            let remaining: Vec<Vec<u8>> = val
                .split(|&b| b == b',' || b == b' ')
                .map(trim_ascii_ws)
                .filter(|s| !s.is_empty())
                .filter(|s| {
                    parse_u16_ascii(s)
                        .map(|r| !to_remove.contains(&r))
                        .unwrap_or(true)
                })
                .map(|s| s.to_vec())
                .collect();
            if remaining.is_empty() {
                sfile.remove_flag(b'l');
            } else {
                f.val = Some(remaining.join(&b','));
            }
        }
    }
}

fn apply_admin_mutations(
    sfile: &mut SccsFile,
    opts: &AdminOpts<'_>,
    sys: &mut dyn Sys,
    program_name: &[u8],
) -> Result<(), i32> {
    for &(key, val) in &opts.add_flags {
        if key == b'c' {
            let Some(v) = val.and_then(parse_u16_ascii) else {
                emit_diag(sys, program_name, None, b"invalid ceiling flag value");
                return Err(1);
            };
            if v == 0 || v > 9999 {
                emit_diag(sys, program_name, None, b"ceiling out of range");
                return Err(1);
            }
        } else if key == b'f' {
            let Some(v) = val.and_then(parse_u16_ascii) else {
                emit_diag(sys, program_name, None, b"invalid floor flag value");
                return Err(1);
            };
            if v == 0 || v > 9999 {
                emit_diag(sys, program_name, None, b"floor out of range");
                return Err(1);
            }
        } else if key == b'd' {
            let Some(v) = val else {
                emit_diag(sys, program_name, None, b"missing SID for -fd");
                return Err(1);
            };
            if SidKind::parse(v).is_none() {
                emit_diag(sys, program_name, None, b"invalid SID for -fd");
                return Err(1);
            }
        }
        sfile.set_flag(key, val.map(|v| v.to_vec()));
    }
    for &(key, val) in &opts.del_flags {
        if key == b'l' {
            unlock_release_flag(sfile, val);
        } else {
            sfile.remove_flag(key);
        }
    }
    for &u in &opts.add_users {
        if !sfile.users.iter().any(|existing| existing.as_slice() == u) {
            sfile.users.push(u.to_vec());
        }
    }
    for &u in &opts.del_users {
        sfile.users.retain(|existing| existing.as_slice() != u);
    }
    if let Some(tname) = opts.t_opt {
        if tname.is_empty() {
            sfile.comments_text.clear();
        } else {
            let data = match sys.read_file(tname) {
                Ok(d) => d,
                Err(e) => {
                    emit_diag(sys, program_name, Some(e), tname);
                    return Err(1);
                }
            };
            sfile.comments_text = split_lines_no_eol(&data)
                .0
                .into_iter()
                .map(|l| l.to_vec())
                .collect();
        }
    }
    Ok(())
}

pub fn run_admin(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let (opts, operands) = match parse_admin_args(program_name, args, sys) {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    if operands.is_empty() {
        emit_diag(sys, program_name, None, b"missing file operand");
        return 1;
    }

    let mut rc = 0;
    if opts.init_new {
        // Creating new SCCS file(s)
        let mut init_lines: Vec<Vec<u8>> = Vec::new();
        if let Some(iname) = opts.init_file {
            if operands.len() != 1 {
                emit_diag(sys, program_name, None, b"-i requires a single newfile");
                return 1;
            }
            let data = if iname.is_empty() {
                match read_all_stdin(sys) {
                    Ok(d) => d,
                    Err(e) => {
                        emit_diag(sys, program_name, Some(e), b"standard input");
                        return 1;
                    }
                }
            } else {
                match sys.read_file(iname) {
                    Ok(d) => d,
                    Err(e) => {
                        emit_diag(sys, program_name, Some(e), iname);
                        return 1;
                    }
                }
            };
            for l in split_lines_no_eol(&data).0 {
                if l.first() == Some(&SOH) {
                    emit_diag(sys, program_name, None, b"input line begins with SOH");
                    return 1;
                }
                init_lines.push(l.to_vec());
            }
        }

        let initial_sid = if let Some(rspec) = opts.rel_spec {
            match SidKind::parse(rspec) {
                Some(SidKind::Rel(r)) => Sid { rel: r, lev: 1, br: 0, seq: 0 },
                Some(SidKind::Trunk(r, l)) => Sid { rel: r, lev: l, br: 0, seq: 0 },
                _ => {
                    emit_diag(sys, program_name, None, b"invalid initial release SID");
                    return 1;
                }
            }
        } else {
            Sid { rel: 1, lev: 1, br: 0, seq: 0 }
        };

        for &target in &operands {
            if !is_s_file_name(target) {
                emit_diag(sys, program_name, None, b"not an SCCS file name");
                rc = 1;
                continue;
            }
            if sys.stat(target, true).is_ok() || sys.read_file(target).is_ok() {
                emit_diag(sys, program_name, None, b"file already exists");
                rc = 1;
                continue;
            }

            let login = current_login(sys);
            let (year, mon, day, hh, mm, ss) = current_ymd_hms(sys);
            let date = format_sccs_date(year, mon, day);
            let time = format_sccs_time(hh, mm, ss);

            let comments: Vec<Vec<u8>> = if let Some(y) = opts.y_opt {
                if y.is_empty() {
                    Vec::new()
                } else {
                    split_lines_no_eol(y)
                        .0
                        .into_iter()
                        .map(|l| l.to_vec())
                        .collect()
                }
            } else {
                let mut msg = Vec::from(&b"date and time created "[..]);
                msg.extend_from_slice(&date);
                msg.push(b' ');
                msg.extend_from_slice(&time);
                msg.extend_from_slice(b" by ");
                msg.extend_from_slice(&login);
                vec![msg]
            };

            let mut body = Vec::new();
            if opts.init_file.is_some() {
                body.push(BodyLine::Insert(1));
                for l in &init_lines {
                    body.push(BodyLine::Text(l.clone()));
                }
                body.push(BodyLine::End(1));
            }

            let delta = DeltaEntry {
                inserted: init_lines.len() as u32,
                deleted: 0,
                unchanged: 0,
                dtype: b'D',
                sid: initial_sid,
                date,
                time,
                pgmr: login,
                seqno: 1,
                pred_seqno: 0,
                included: Vec::new(),
                excluded: Vec::new(),
                ignored: Vec::new(),
                mrs: Vec::new(),
                comments,
            };

            let mut sfile = SccsFile {
                stored_checksum: 0,
                deltas: vec![delta],
                users: Vec::new(),
                flags: Vec::new(),
                comments_text: Vec::new(),
                body,
            };
            if apply_admin_mutations(&mut sfile, &opts, sys, program_name).is_err() {
                rc = 1;
                continue;
            }
            match validate_mrs(sys, &sfile, target, opts.m_opt) {
                Ok(mrs) => {
                    if let Some(d0) = sfile.deltas.first_mut() {
                        d0.mrs = mrs;
                    }
                }
                Err(msg) => {
                    emit_diag(sys, program_name, None, msg);
                    rc = 1;
                    continue;
                }
            }

            let Ok(z_path) = acquire_z_lock(sys, target) else {
                emit_diag(sys, program_name, None, b"cannot create lock file");
                rc = 1;
                continue;
            };
            let res = write_s_file_atomic(sys, target, &mut sfile);
            release_z_lock(sys, &z_path);
            if let Err(e) = res {
                emit_diag(sys, program_name, Some(e), target);
                rc = 1;
            }
        }
        return rc;
    }

    // Modifying or checking existing SCCS files
    let (paths, _) = match expand_sccs_operands(&operands, sys) {
        Ok(v) => v,
        Err(e) => {
            emit_diag(sys, program_name, Some(e), b"stdin");
            return 1;
        }
    };

    for path in paths {
        if !is_s_file_name(&path) {
            emit_diag(sys, program_name, None, b"not an SCCS file name");
            rc = 1;
            continue;
        }
        let raw = match sys.read_file(&path) {
            Ok(b) => b,
            Err(e) => {
                emit_diag(sys, program_name, Some(e), &path);
                rc = 1;
                continue;
            }
        };

        if opts.recompute_z && !opts.check_h {
            // Recompute checksum even if stored checksum was corrupted
            if let Some(nl) = raw.iter().position(|&b| b == b'\n') {
                let mut patched = raw.clone();
                if patched.len() >= 7 && patched[0] == SOH && patched[1] == b'h' {
                    let sum = compute_sccs_checksum(&patched[nl + 1..]);
                    let hdr = format!("\x01h{sum:05}").into_bytes();
                    patched[..7].copy_from_slice(&hdr);
                    if let Err(err) = SccsFile::parse(&patched) {
                        emit_diag(sys, program_name, None, err);
                        rc = 1;
                        continue;
                    }
                    let Ok(z_path) = acquire_z_lock(sys, &path) else {
                        emit_diag(sys, program_name, None, b"cannot create lock file");
                        rc = 1;
                        continue;
                    };
                    let x_path = sccs_aux_path(&path, b'x');
                    let wr = write_all_file_mode(sys, &x_path, &patched, 0o444, false)
                        .and_then(|()| sys.rename_noreplace(&x_path, &path, false));
                    release_z_lock(sys, &z_path);
                    if let Err(e) = wr {
                        let _ = sys.unlink(&x_path);
                        emit_diag(sys, program_name, Some(e), &path);
                        rc = 1;
                    }
                    continue;
                }
            }
            emit_diag(sys, program_name, None, b"corrupted SCCS file");
            rc = 1;
            continue;
        }

        let mut sfile = match SccsFile::parse(&raw) {
            Ok(sf) => sf,
            Err(msg) => {
                emit_diag(sys, program_name, None, msg);
                rc = 1;
                continue;
            }
        };
        if opts.check_h {
            continue;
        }
        if apply_admin_mutations(&mut sfile, &opts, sys, program_name).is_err() {
            rc = 1;
            continue;
        }
        let Ok(z_path) = acquire_z_lock(sys, &path) else {
            emit_diag(sys, program_name, None, b"cannot create lock file");
            rc = 1;
            continue;
        };
        let res = write_s_file_atomic(sys, &path, &mut sfile);
        release_z_lock(sys, &z_path);
        if let Err(e) = res {
            emit_diag(sys, program_name, Some(e), &path);
            rc = 1;
        }
    }
    rc
}

// ---------------------------------------------------------------------------
// 2. `get`
// ---------------------------------------------------------------------------

struct GetOpts<'a> {
    b_flag: bool,
    e_flag: bool,
    g_flag: bool,
    k_flag: bool,
    l_flag: bool,
    big_l_flag: bool,
    m_flag: bool,
    n_flag: bool,
    p_flag: bool,
    s_flag: bool,
    t_flag: bool,
    cutoff: Option<&'a [u8]>,
    inc_list: Option<&'a [u8]>,
    exc_list: Option<&'a [u8]>,
    sid_arg: Option<&'a [u8]>,
}

fn parse_get_args<'a>(
    program_name: &[u8],
    args: &'a [&'a [u8]],
    sys: &mut dyn Sys,
) -> Result<(GetOpts<'a>, Vec<&'a [u8]>), i32> {
    let mut opts = GetOpts {
        b_flag: false,
        e_flag: false,
        g_flag: false,
        k_flag: false,
        l_flag: false,
        big_l_flag: false,
        m_flag: false,
        n_flag: false,
        p_flag: false,
        s_flag: false,
        t_flag: false,
        cutoff: None,
        inc_list: None,
        exc_list: None,
        sid_arg: None,
    };
    let mut operands = Vec::new();
    let mut idx = 0usize;
    let mut end_opts = false;

    while idx < args.len() {
        let arg = args[idx];
        if !end_opts && arg == b"--" {
            end_opts = true;
            idx += 1;
            continue;
        }
        if !end_opts && arg.len() > 1 && arg[0] == b'-' {
            let mut j = 1usize;
            while j < arg.len() {
                let c = arg[j];
                match c {
                    b'b' => opts.b_flag = true,
                    b'e' => {
                        opts.e_flag = true;
                        opts.k_flag = true;
                    }
                    b'g' => opts.g_flag = true,
                    b'k' => opts.k_flag = true,
                    b'l' => opts.l_flag = true,
                    b'L' => opts.big_l_flag = true,
                    b'm' => opts.m_flag = true,
                    b'n' => opts.n_flag = true,
                    b'p' => opts.p_flag = true,
                    b's' => opts.s_flag = true,
                    b't' => opts.t_flag = true,
                    b'c' | b'i' | b'r' | b'x' => {
                        let val = if j + 1 < arg.len() {
                            &arg[j + 1..]
                        } else {
                            idx += 1;
                            if idx >= args.len() {
                                let msg = format!("option requires an argument -- '{}'", c as char);
                                emit_diag(sys, program_name, None, msg.as_bytes());
                                return Err(1);
                            }
                            args[idx]
                        };
                        match c {
                            b'c' => opts.cutoff = Some(val),
                            b'i' => opts.inc_list = Some(val),
                            b'r' => opts.sid_arg = Some(val),
                            b'x' => opts.exc_list = Some(val),
                            _ => {}
                        }
                        break;
                    }
                    _ => {
                        let msg = format!("invalid option -- '{}'", c as char);
                        emit_diag(sys, program_name, None, msg.as_bytes());
                        return Err(1);
                    }
                }
                j += 1;
            }
        } else {
            operands.push(arg);
        }
        idx += 1;
    }
    Ok((opts, operands))
}

fn format_delta_summary(sfile: &SccsFile, applied: &BTreeSet<u32>) -> Vec<u8> {
    let mut out = Vec::new();
    for d in &sfile.deltas {
        if d.dtype == b'R' {
            continue;
        }
        let mark = if applied.contains(&d.seqno) { b'*' } else { b' ' };
        out.push(mark);
        out.push(b'd');
        out.push(b' ');
        out.extend_from_slice(&d.sid.format_bytes());
        out.push(b'\t');
        out.extend_from_slice(&d.date);
        out.push(b' ');
        out.extend_from_slice(&d.time);
        out.push(b' ');
        out.extend_from_slice(&d.pgmr);
        out.push(b'\n');
        for c in &d.comments {
            out.push(b'\t');
            out.extend_from_slice(c);
            out.push(b'\n');
        }
    }
    out
}

fn resolve_abs_path(sys: &dyn Sys, path: &[u8]) -> Vec<u8> {
    if path.starts_with(b"/") {
        path.to_vec()
    } else if let Ok(cwd) = sys.getcwd() {
        join_path(&cwd, path)
    } else {
        path.to_vec()
    }
}

pub fn run_get(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let (opts, operands) = match parse_get_args(program_name, args, sys) {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    if operands.is_empty() {
        emit_diag(sys, program_name, None, b"missing file operand");
        return 1;
    }

    let cutoff_ts = if let Some(cstr) = opts.cutoff {
        match SccsTimestamp::from_cutoff(cstr) {
            Some(ts) => Some(ts),
            None => {
                emit_diag(sys, program_name, None, b"bad cutoff date-time");
                return 1;
            }
        }
    } else {
        None
    };

    let (paths, multi) = match expand_sccs_operands(&operands, sys) {
        Ok(v) => v,
        Err(e) => {
            emit_diag(sys, program_name, Some(e), b"stdin");
            return 1;
        }
    };

    let mut rc = 0;
    let login = current_login(sys);
    let (year, mon, day, hh, mm, ss) = current_ymd_hms(sys);
    let cur_date = format_sccs_date(year, mon, day);
    let cur_time = format_sccs_time(hh, mm, ss);

    for path in paths {
        if !is_s_file_name(&path) {
            emit_diag(sys, program_name, None, b"not an SCCS file name");
            rc = 1;
            continue;
        }
        let raw = match sys.read_file(&path) {
            Ok(b) => b,
            Err(e) => {
                emit_diag(sys, program_name, Some(e), &path);
                rc = 1;
                continue;
            }
        };
        let sfile = match SccsFile::parse(&raw) {
            Ok(sf) => sf,
            Err(msg) => {
                emit_diag(sys, program_name, None, msg);
                rc = 1;
                continue;
            }
        };

        let p_path = sccs_aux_path(&path, b'p');
        let mut p_entries = match read_pfile(sys, &p_path) {
            Ok(p) => p,
            Err(msg) => {
                emit_diag(sys, program_name, None, msg);
                rc = 1;
                continue;
            }
        };

        let resolved = match resolve_get_target(
            &sfile,
            &p_entries,
            opts.sid_arg,
            opts.b_flag,
            opts.t_flag,
            cutoff_ts,
        ) {
            Ok(r) => r,
            Err(msg) => {
                emit_diag(sys, program_name, None, msg);
                rc = 1;
                continue;
            }
        };

        if opts.e_flag {
            if !sfile.user_authorized(sys, &login) {
                emit_diag(sys, program_name, None, b"user not authorized to make deltas");
                rc = 1;
                continue;
            }
            if resolved.retrieved_sid.rel < sfile.floor_rel() {
                emit_diag(sys, program_name, None, b"release below floor");
                rc = 1;
                continue;
            }
            if resolved.retrieved_sid.rel > sfile.ceiling_rel() {
                emit_diag(sys, program_name, None, b"release above ceiling");
                rc = 1;
                continue;
            }
            if sfile.is_release_locked(resolved.retrieved_sid.rel) {
                emit_diag(sys, program_name, None, b"release is locked");
                rc = 1;
                continue;
            }
            let same_sid_locked = p_entries
                .iter()
                .any(|p| p.old_sid == resolved.retrieved_sid);
            if same_sid_locked && sfile.get_flag(b'j').is_none() {
                emit_diag(sys, program_name, None, b"being edited");
                rc = 1;
                continue;
            }
        }

        let cli_inc = if let Some(ilist) = opts.inc_list {
            match resolve_sid_range_list(&sfile, ilist) {
                Ok(v) => v,
                Err(msg) => {
                    emit_diag(sys, program_name, None, msg);
                    rc = 1;
                    continue;
                }
            }
        } else {
            Vec::new()
        };
        let cli_exc = if let Some(xlist) = opts.exc_list {
            match resolve_sid_range_list(&sfile, xlist) {
                Ok(v) => v,
                Err(msg) => {
                    emit_diag(sys, program_name, None, msg);
                    rc = 1;
                    continue;
                }
            }
        } else {
            Vec::new()
        };

        let applied_res = compute_applied_set(
            &sfile,
            resolved.retrieved_seq,
            &cli_inc,
            &cli_exc,
            cutoff_ts,
        );

        let lines = reconstruct_body(&sfile, &applied_res.applied);
        let num_lines = lines.len();

        // Check `i` flag if keywords are being checked
        if !opts.k_flag && !opts.g_flag {
            if let Some(iflag) = sfile.get_flag(b'i') {
                let required = iflag.val.as_deref().unwrap_or(b"");
                if !lines_contain_substr(&lines, required) {
                    emit_diag(sys, program_name, None, b"No id keywords");
                    rc = 1;
                    continue;
                }
            }
        }

        // Write `l.` file or `-L` stdout summary
        if opts.l_flag || opts.big_l_flag {
            let summary = format_delta_summary(&sfile, &applied_res.applied);
            if opts.big_l_flag {
                if write_stdout_checked(sys, program_name, &summary, 1).is_err() {
                    return 1;
                }
            }
            if opts.l_flag {
                let gbase = gfile_basename(&path);
                let mut l_name = Vec::with_capacity(2 + gbase.len());
                l_name.extend_from_slice(b"l.");
                l_name.extend_from_slice(gbase);
                if let Err(e) = write_all_file_mode(sys, &l_name, &summary, 0o444, false) {
                    emit_diag(sys, program_name, Some(e), &l_name);
                    rc = 1;
                    continue;
                }
            }
        }

        // Prepare output text if not -g
        if !opts.g_flag {
            let newest_delta = sfile
                .deltas
                .iter()
                .filter(|d| applied_res.applied.contains(&d.seqno))
                .max_by_key(|d| d.seqno);
            let delta_date = newest_delta.map(|d| d.date.clone()).unwrap_or_else(|| cur_date.clone());
            let delta_time = newest_delta.map(|d| d.time.clone()).unwrap_or_else(|| cur_time.clone());

            let mod_name = sfile.module_name(&path);
            let kw_ctx = KeywordCtx {
                mod_name,
                sid: resolved.retrieved_sid,
                sid_bytes: resolved.retrieved_sid.format_bytes(),
                cur_yy_mm_dd: cur_date.clone(),
                cur_mm_dd_yy: sccs_date_to_us_date(&cur_date),
                cur_hh_mm_ss: cur_time.clone(),
                delta_yy_mm_dd: delta_date.clone(),
                delta_mm_dd_yy: sccs_date_to_us_date(&delta_date),
                delta_hh_mm_ss: delta_time,
                type_val: sfile.type_flag(),
                s_filename: basename_bytes(&path),
                s_abspath: resolve_abs_path(sys, &path),
                q_val: sfile.get_flag(b'q').and_then(|f| f.val.as_deref()).unwrap_or(b""),
            };

            let mut rendered = Vec::new();
            let mut any_kw_replaced = false;
            for (i, line) in lines.iter().enumerate() {
                if opts.n_flag {
                    rendered.extend_from_slice(mod_name);
                    rendered.push(b'\t');
                }
                if opts.m_flag {
                    if let Some(d) = sfile.find_by_seq(line.inserter_seq) {
                        rendered.extend_from_slice(&d.sid.format_bytes());
                    } else {
                        rendered.extend_from_slice(&kw_ctx.sid_bytes);
                    }
                    rendered.push(b'\t');
                }
                if opts.k_flag {
                    rendered.extend_from_slice(&line.text);
                } else {
                    let (exp, rep) = expand_keywords_line(&line.text, i + 1, &kw_ctx);
                    if rep {
                        any_kw_replaced = true;
                    }
                    rendered.extend_from_slice(&exp);
                }
                rendered.push(b'\n');
            }
            let _ = any_kw_replaced;

            if opts.p_flag {
                if write_stdout_checked(sys, program_name, &rendered, 1).is_err() {
                    return 1;
                }
            } else {
                let gpath = gfile_basename(&path);
                if let Ok(st) = sys.stat(gpath, false) {
                    if (st.mode & 0o222) != 0 && !opts.k_flag {
                        emit_diag(sys, program_name, None, b"writable g-file exists");
                        rc = 1;
                        continue;
                    }
                    let _ = sys.unlink(gpath);
                }
                let gmode = if opts.e_flag { 0o644 } else { 0o444 };
                if let Err(e) = write_all_file_mode(sys, gpath, &rendered, gmode, false) {
                    emit_diag(sys, program_name, Some(e), gpath);
                    rc = 1;
                    continue;
                }
            }
        }

        if opts.e_flag {
            // If joint edit produced same new_sid as existing p-entry, bump to a new branch
            let mut actual_new_sid = resolved.new_sid;
            if p_entries.iter().any(|p| p.new_sid == actual_new_sid) {
                let mb = max_branch_at(
                    &sfile.active_deltas(),
                    &p_entries,
                    resolved.retrieved_sid.rel,
                    resolved.retrieved_sid.lev,
                );
                actual_new_sid = Sid {
                    rel: resolved.retrieved_sid.rel,
                    lev: resolved.retrieved_sid.lev,
                    br: mb + 1,
                    seq: 1,
                };
            }
            p_entries.push(PEntry {
                old_sid: resolved.retrieved_sid,
                new_sid: actual_new_sid,
                login: login.clone(),
                date: cur_date.clone(),
                time: cur_time.clone(),
                inc_raw: opts.inc_list.map(|s| s.to_vec()),
                exc_raw: opts.exc_list.map(|s| s.to_vec()),
            });
            if let Err(e) = write_pfile(sys, &p_path, &p_entries) {
                emit_diag(sys, program_name, Some(e), &p_path);
                rc = 1;
                continue;
            }
            if !opts.s_flag {
                let mut info = Vec::new();
                if multi {
                    info.push(b'\n');
                    info.extend_from_slice(&path);
                    info.extend_from_slice(b":\n");
                }
                info.extend_from_slice(&resolved.retrieved_sid.format_bytes());
                info.push(b'\n');
                info.extend_from_slice(b"new delta ");
                info.extend_from_slice(&actual_new_sid.format_bytes());
                info.push(b'\n');
                info.extend_from_slice(format!("{num_lines} lines\n").as_bytes());
                if opts.p_flag || opts.big_l_flag {
                    emit_stderr(sys, &info);
                } else if write_stdout_checked(sys, program_name, &info, 1).is_err() {
                    return 1;
                }
            }
        } else if !opts.s_flag {
            let mut info = Vec::new();
            if multi {
                info.push(b'\n');
                info.extend_from_slice(&path);
                info.extend_from_slice(b":\n");
            }
            info.extend_from_slice(&resolved.retrieved_sid.format_bytes());
            info.push(b'\n');
            if !applied_res.included_sids.is_empty() {
                info.extend_from_slice(b"Included:\n");
                for s in &applied_res.included_sids {
                    info.extend_from_slice(&s.format_bytes());
                    info.push(b'\n');
                }
            }
            if !applied_res.excluded_sids.is_empty() {
                info.extend_from_slice(b"Excluded:\n");
                for s in &applied_res.excluded_sids {
                    info.extend_from_slice(&s.format_bytes());
                    info.push(b'\n');
                }
            }
            info.extend_from_slice(format!("{num_lines} lines\n").as_bytes());
            if opts.p_flag || opts.big_l_flag {
                emit_stderr(sys, &info);
            } else if write_stdout_checked(sys, program_name, &info, 1).is_err() {
                return 1;
            }
        }
    }

    finish_stdout(sys, program_name, rc, 1)
}

// ---------------------------------------------------------------------------
// 3. `delta`
// ---------------------------------------------------------------------------

struct DeltaOpts<'a> {
    n_flag: bool,
    p_flag: bool,
    s_flag: bool,
    g_list: Option<&'a [u8]>,
    m_list: Option<&'a [u8]>,
    sid_arg: Option<&'a [u8]>,
    y_comment: Option<&'a [u8]>,
}

fn parse_delta_args<'a>(
    program_name: &[u8],
    args: &'a [&'a [u8]],
    sys: &mut dyn Sys,
) -> Result<(DeltaOpts<'a>, Vec<&'a [u8]>), i32> {
    let mut opts = DeltaOpts {
        n_flag: false,
        p_flag: false,
        s_flag: false,
        g_list: None,
        m_list: None,
        sid_arg: None,
        y_comment: None,
    };
    let mut operands = Vec::new();
    let mut idx = 0usize;
    let mut end_opts = false;

    while idx < args.len() {
        let arg = args[idx];
        if !end_opts && arg == b"--" {
            end_opts = true;
            idx += 1;
            continue;
        }
        if !end_opts && arg.len() > 1 && arg[0] == b'-' {
            let mut j = 1usize;
            while j < arg.len() {
                let c = arg[j];
                match c {
                    b'n' => opts.n_flag = true,
                    b'p' => opts.p_flag = true,
                    b's' => opts.s_flag = true,
                    b'y' => {
                        opts.y_comment = Some(&arg[j + 1..]);
                        break;
                    }
                    b'm' => {
                        opts.m_list = Some(&arg[j + 1..]);
                        break;
                    }
                    b'g' | b'r' => {
                        let val = if j + 1 < arg.len() {
                            &arg[j + 1..]
                        } else {
                            idx += 1;
                            if idx >= args.len() {
                                let msg = format!("option requires an argument -- '{}'", c as char);
                                emit_diag(sys, program_name, None, msg.as_bytes());
                                return Err(1);
                            }
                            args[idx]
                        };
                        if c == b'g' {
                            opts.g_list = Some(val);
                        } else {
                            opts.sid_arg = Some(val);
                        }
                        break;
                    }
                    _ => {
                        let msg = format!("invalid option -- '{}'", c as char);
                        emit_diag(sys, program_name, None, msg.as_bytes());
                        return Err(1);
                    }
                }
                j += 1;
            }
        } else {
            operands.push(arg);
        }
        idx += 1;
    }
    Ok((opts, operands))
}

fn read_prompted_comment(sys: &mut dyn Sys) -> Vec<Vec<u8>> {
    if sys.is_tty(0) {
        let _ = sys.write_stdout(b"comments? ");
        let _ = sys.flush_stdout();
    }
    let mut buf = Vec::new();
    let mut b = [0u8; 1];
    loop {
        match sys.read_stdin(&mut b) {
            Ok(0) | Err(_) => break,
            Ok(_) => {
                if b[0] == b'\n' {
                    if buf.ends_with(b"\\") {
                        buf.pop();
                        buf.push(b'\n');
                        continue;
                    }
                    break;
                }
                buf.push(b[0]);
            }
        }
    }
    if buf.is_empty() {
        Vec::new()
    } else {
        split_lines_no_eol(&buf)
            .0
            .into_iter()
            .map(|l| l.to_vec())
            .collect()
    }
}

fn format_normal_diff(a: &[&[u8]], b: &[&[u8]]) -> Vec<u8> {
    let ops = diff_by(a, b, |x, y| x == y);
    let hunks = diff_change_hunks(&ops);
    let mut out = Vec::new();
    for h in hunks {
        if h.a_len > 0 && h.b_len > 0 {
            let a_end = h.a_start + h.a_len;
            let b_end = h.b_start + h.b_len;
            if h.a_len == 1 {
                out.extend_from_slice(format!("{}c", h.a_start + 1).as_bytes());
            } else {
                out.extend_from_slice(format!("{},{}c", h.a_start + 1, a_end).as_bytes());
            }
            if h.b_len == 1 {
                out.extend_from_slice(format!("{}\n", h.b_start + 1).as_bytes());
            } else {
                out.extend_from_slice(format!("{},{}\n", h.b_start + 1, b_end).as_bytes());
            }
            for &l in &a[h.a_start..a_end] {
                out.extend_from_slice(b"< ");
                out.extend_from_slice(l);
                out.push(b'\n');
            }
            out.extend_from_slice(b"---\n");
            for &l in &b[h.b_start..b_end] {
                out.extend_from_slice(b"> ");
                out.extend_from_slice(l);
                out.push(b'\n');
            }
        } else if h.a_len > 0 {
            let a_end = h.a_start + h.a_len;
            if h.a_len == 1 {
                out.extend_from_slice(format!("{}d{}\n", h.a_start + 1, h.b_start).as_bytes());
            } else {
                out.extend_from_slice(format!("{},{}d{}\n", h.a_start + 1, a_end, h.b_start).as_bytes());
            }
            for &l in &a[h.a_start..a_end] {
                out.extend_from_slice(b"< ");
                out.extend_from_slice(l);
                out.push(b'\n');
            }
        } else if h.b_len > 0 {
            let b_end = h.b_start + h.b_len;
            if h.b_len == 1 {
                out.extend_from_slice(format!("{}a{}\n", h.a_start, h.b_start + 1).as_bytes());
            } else {
                out.extend_from_slice(format!("{}a{},{}\n", h.a_start, h.b_start + 1, b_end).as_bytes());
            }
            for &l in &b[h.b_start..b_end] {
                out.extend_from_slice(b"> ");
                out.extend_from_slice(l);
                out.push(b'\n');
            }
        }
    }
    out
}

fn weave_delta_into_body(
    body: Vec<BodyLine>,
    parent_lines: &[ReconstructedLine],
    new_lines: &[&[u8]],
    ops: &[DiffOp],
    new_seq: u32,
) -> (Vec<BodyLine>, u32, u32, u32) {
    let mut inserted_count = 0u32;
    let mut deleted_count = 0u32;
    let mut unchanged_count = 0u32;
    for &op in ops {
        match op {
            DiffOp::Equal(_, _) => unchanged_count += 1,
            DiffOp::Delete(_) => deleted_count += 1,
            DiffOp::Insert(_) => inserted_count += 1,
        }
    }

    let hunks = diff_change_hunks(ops);
    // Track deletions at exact body indices, and insertions before/after body indices.
    let mut deleted_body_indices = BTreeSet::new();
    let mut insert_before: BTreeMap<usize, Vec<Vec<u8>>> = BTreeMap::new();
    let mut insert_after: BTreeMap<usize, Vec<Vec<u8>>> = BTreeMap::new();
    let mut append_eof: Vec<Vec<u8>> = Vec::new();

    for h in &hunks {
        if h.a_len > 0 {
            for idx in h.a_start..h.a_start + h.a_len {
                deleted_body_indices.insert(parent_lines[idx].body_idx);
            }
        }
        if h.b_len > 0 {
            let lines_to_ins: Vec<Vec<u8>> = new_lines[h.b_start..h.b_start + h.b_len]
                .iter()
                .map(|l| l.to_vec())
                .collect();
            if h.a_len > 0 {
                let last_del_bidx = parent_lines[h.a_start + h.a_len - 1].body_idx;
                insert_after.entry(last_del_bidx).or_default().extend(lines_to_ins);
            } else if h.a_start < parent_lines.len() {
                let target_bidx = parent_lines[h.a_start].body_idx;
                insert_before.entry(target_bidx).or_default().extend(lines_to_ins);
            } else {
                append_eof.extend(lines_to_ins);
            }
        }
    }

    let mut out = Vec::with_capacity(body.len() + hunks.len() * 4);
    let mut in_delete = false;

    for (bidx, bl) in body.into_iter().enumerate() {
        let is_del = deleted_body_indices.contains(&bidx);
        if in_delete && !is_del {
            out.push(BodyLine::End(new_seq));
            in_delete = false;
        }
        if let Some(ins_lines) = insert_before.get(&bidx) {
            out.push(BodyLine::Insert(new_seq));
            for l in ins_lines {
                out.push(BodyLine::Text(l.clone()));
            }
            out.push(BodyLine::End(new_seq));
        }
        if is_del && !in_delete {
            out.push(BodyLine::Delete(new_seq));
            in_delete = true;
        }
        out.push(bl);
        if let Some(ins_lines) = insert_after.get(&bidx) {
            if in_delete {
                out.push(BodyLine::End(new_seq));
                in_delete = false;
            }
            out.push(BodyLine::Insert(new_seq));
            for l in ins_lines {
                out.push(BodyLine::Text(l.clone()));
            }
            out.push(BodyLine::End(new_seq));
        }
    }
    if in_delete {
        out.push(BodyLine::End(new_seq));
    }
    if !append_eof.is_empty() {
        out.push(BodyLine::Insert(new_seq));
        for l in append_eof {
            out.push(BodyLine::Text(l));
        }
        out.push(BodyLine::End(new_seq));
    }

    (out, inserted_count, deleted_count, unchanged_count)
}

pub fn run_delta(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let (opts, operands) = match parse_delta_args(program_name, args, sys) {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    if operands.is_empty() {
        emit_diag(sys, program_name, None, b"missing file operand");
        return 1;
    }
    if operands.len() == 1 && operands[0] == b"-" && opts.y_comment.is_none() {
        emit_diag(sys, program_name, None, b"-y required when file operand is '-'");
        return 1;
    }

    let (paths, multi) = match expand_sccs_operands(&operands, sys) {
        Ok(v) => v,
        Err(e) => {
            emit_diag(sys, program_name, Some(e), b"stdin");
            return 1;
        }
    };

    let mut rc = 0;
    let login = current_login(sys);
    let (year, mon, day, hh, mm, ss) = current_ymd_hms(sys);
    let cur_date = format_sccs_date(year, mon, day);
    let cur_time = format_sccs_time(hh, mm, ss);

    for path in paths {
        if !is_s_file_name(&path) {
            emit_diag(sys, program_name, None, b"not an SCCS file name");
            rc = 1;
            continue;
        }
        let raw = match sys.read_file(&path) {
            Ok(b) => b,
            Err(e) => {
                emit_diag(sys, program_name, Some(e), &path);
                rc = 1;
                continue;
            }
        };
        let mut sfile = match SccsFile::parse(&raw) {
            Ok(sf) => sf,
            Err(msg) => {
                emit_diag(sys, program_name, None, msg);
                rc = 1;
                continue;
            }
        };

        let p_path = sccs_aux_path(&path, b'p');
        let mut p_entries = match read_pfile(sys, &p_path) {
            Ok(p) => p,
            Err(msg) => {
                emit_diag(sys, program_name, None, msg);
                rc = 1;
                continue;
            }
        };

        let req_sid = if let Some(s) = opts.sid_arg {
            match Sid::parse_exact(s) {
                Some(parsed) => Some(parsed),
                None => {
                    emit_diag(sys, program_name, None, b"invalid SID");
                    rc = 1;
                    continue;
                }
            }
        } else {
            None
        };

        let matching_indices: Vec<usize> = p_entries
            .iter()
            .enumerate()
            .filter(|(_, p)| {
                if p.login != login {
                    return false;
                }
                if let Some(target) = req_sid {
                    p.old_sid == target || p.new_sid == target
                } else {
                    true
                }
            })
            .map(|(i, _)| i)
            .collect();

        if matching_indices.is_empty() {
            emit_diag(sys, program_name, None, b"no matching p-file entry");
            rc = 1;
            continue;
        }
        if matching_indices.len() > 1 {
            emit_diag(sys, program_name, None, b"ambiguous p-file entry; specify -r SID");
            rc = 1;
            continue;
        }
        let p_idx = matching_indices[0];
        let p_ent = p_entries[p_idx].clone();

        let g_path = gfile_basename(&path);
        let g_bytes = match sys.read_file(g_path) {
            Ok(b) => b,
            Err(e) => {
                emit_diag(sys, program_name, Some(e), g_path);
                rc = 1;
                continue;
            }
        };
        let new_lines = split_lines_no_eol(&g_bytes).0;
        if new_lines.iter().any(|l| l.first() == Some(&SOH)) {
            emit_diag(sys, program_name, None, b"g-file line begins with SOH");
            rc = 1;
            continue;
        }

        let mrs = match validate_mrs(sys, &sfile, &path, opts.m_list) {
            Ok(m) => m,
            Err(msg) => {
                emit_diag(sys, program_name, None, msg);
                rc = 1;
                continue;
            }
        };

        let comments: Vec<Vec<u8>> = if let Some(y) = opts.y_comment {
            if y.is_empty() {
                Vec::new()
            } else {
                split_lines_no_eol(y)
                    .0
                    .into_iter()
                    .map(|l| l.to_vec())
                    .collect()
            }
        } else {
            read_prompted_comment(sys)
        };

        let parent_delta = match sfile.find_active_by_sid(p_ent.old_sid) {
            Some(d) => d.clone(),
            None => {
                emit_diag(sys, program_name, None, b"parent SID not found");
                rc = 1;
                continue;
            }
        };

        let inc_seqs = if let Some(ref raw_i) = p_ent.inc_raw {
            match resolve_sid_range_list(&sfile, raw_i) {
                Ok(v) => v,
                Err(msg) => {
                    emit_diag(sys, program_name, None, msg);
                    rc = 1;
                    continue;
                }
            }
        } else {
            Vec::new()
        };
        let exc_seqs = if let Some(ref raw_x) = p_ent.exc_raw {
            match resolve_sid_range_list(&sfile, raw_x) {
                Ok(v) => v,
                Err(msg) => {
                    emit_diag(sys, program_name, None, msg);
                    rc = 1;
                    continue;
                }
            }
        } else {
            Vec::new()
        };
        let ign_seqs = if let Some(g_str) = opts.g_list {
            match resolve_sid_range_list(&sfile, g_str) {
                Ok(v) => v,
                Err(msg) => {
                    emit_diag(sys, program_name, None, msg);
                    rc = 1;
                    continue;
                }
            }
        } else {
            Vec::new()
        };

        let applied_res = compute_applied_set(&sfile, parent_delta.seqno, &inc_seqs, &exc_seqs, None);
        let parent_lines = reconstruct_body(&sfile, &applied_res.applied);
        let parent_slices: Vec<&[u8]> = parent_lines.iter().map(|l| l.text.as_slice()).collect();

        if let Some(iflag) = sfile.get_flag(b'i') {
            let required = iflag.val.as_deref().unwrap_or(b"");
            let has_kw = if required.is_empty() {
                new_lines.iter().any(|l| {
                    let mut i = 0;
                    while i + 2 < l.len() {
                        if l[i] == b'%' && l[i + 2] == b'%' && l[i + 1].is_ascii_uppercase() {
                            return true;
                        }
                        i += 1;
                    }
                    false
                })
            } else {
                new_lines
                    .iter()
                    .any(|l| l.windows(required.len()).any(|w| w == required))
            };
            if !has_kw {
                emit_diag(sys, program_name, None, b"No id keywords");
                rc = 1;
                continue;
            }
        }

        if opts.p_flag {
            let diff_out = format_normal_diff(&parent_slices, &new_lines);
            if write_stdout_checked(sys, program_name, &diff_out, 1).is_err() {
                return 1;
            }
        }

        // Handle `n` (null delta) flag for skipped trunk releases
        let mut pred_seq = parent_delta.seqno;
        if sfile.get_flag(b'n').is_some() && p_ent.new_sid.is_trunk() {
            let max_r = sfile
                .active_deltas()
                .iter()
                .filter(|d| d.sid.is_trunk())
                .map(|d| d.sid.rel)
                .max()
                .unwrap_or(0);
            if p_ent.new_sid.rel > max_r + 1 {
                for skipped_r in (max_r + 1)..p_ent.new_sid.rel {
                    let nseq = sfile.max_seqno() + 1;
                    let null_delta = DeltaEntry {
                        inserted: 0,
                        deleted: 0,
                        unchanged: parent_lines.len() as u32,
                        dtype: b'D',
                        sid: Sid { rel: skipped_r, lev: 1, br: 0, seq: 0 },
                        date: cur_date.clone(),
                        time: cur_time.clone(),
                        pgmr: login.clone(),
                        seqno: nseq,
                        pred_seqno: pred_seq,
                        included: Vec::new(),
                        excluded: Vec::new(),
                        ignored: Vec::new(),
                        mrs: Vec::new(),
                        comments: vec![b"AUTO NULL DELTA".to_vec()],
                    };
                    sfile.deltas.insert(0, null_delta);
                    pred_seq = nseq;
                }
            }
        }

        let new_seq = sfile.max_seqno() + 1;
        let ops = diff_by(&parent_slices, &new_lines, |a, b| a == b);
        let old_body = core::mem::take(&mut sfile.body);
        let (new_body, ins_cnt, del_cnt, unc_cnt) =
            weave_delta_into_body(old_body, &parent_lines, &new_lines, &ops, new_seq);
        sfile.body = new_body;

        let new_delta = DeltaEntry {
            inserted: ins_cnt,
            deleted: del_cnt,
            unchanged: unc_cnt,
            dtype: b'D',
            sid: p_ent.new_sid,
            date: cur_date.clone(),
            time: cur_time.clone(),
            pgmr: login.clone(),
            seqno: new_seq,
            pred_seqno: pred_seq,
            included: inc_seqs,
            excluded: exc_seqs,
            ignored: ign_seqs,
            mrs,
            comments,
        };
        sfile.deltas.insert(0, new_delta);

        let Ok(z_path) = acquire_z_lock(sys, &path) else {
            emit_diag(sys, program_name, None, b"cannot create lock file");
            rc = 1;
            continue;
        };
        let wr = write_s_file_atomic(sys, &path, &mut sfile);
        release_z_lock(sys, &z_path);
        if let Err(e) = wr {
            emit_diag(sys, program_name, Some(e), &path);
            rc = 1;
            continue;
        }

        p_entries.remove(p_idx);
        if let Err(e) = write_pfile(sys, &p_path, &p_entries) {
            emit_diag(sys, program_name, Some(e), &p_path);
            rc = 1;
            continue;
        }

        if !opts.n_flag {
            let _ = sys.unlink(g_path);
        }

        if !opts.s_flag {
            let mut msg = Vec::new();
            if multi {
                msg.push(b'\n');
                msg.extend_from_slice(&path);
                msg.extend_from_slice(b":\n");
            }
            msg.extend_from_slice(&p_ent.new_sid.format_bytes());
            msg.push(b'\n');
            msg.extend_from_slice(
                format!("{ins_cnt} inserted\n{del_cnt} deleted\n{unc_cnt} unchanged\n").as_bytes(),
            );
            if write_stdout_checked(sys, program_name, &msg, 1).is_err() {
                return 1;
            }
        }
    }

    finish_stdout(sys, program_name, rc, 1)
}

// ---------------------------------------------------------------------------
// 4. `prs`
// ---------------------------------------------------------------------------

struct PrsOpts<'a> {
    a_flag: bool,
    e_flag: bool,
    l_flag: bool,
    cutoff: Option<&'a [u8]>,
    dataspec: Option<&'a [u8]>,
    sid_arg: Option<&'a [u8]>,
}

fn parse_prs_args<'a>(
    program_name: &[u8],
    args: &'a [&'a [u8]],
    sys: &mut dyn Sys,
) -> Result<(PrsOpts<'a>, Vec<&'a [u8]>), i32> {
    let mut opts = PrsOpts {
        a_flag: false,
        e_flag: false,
        l_flag: false,
        cutoff: None,
        dataspec: None,
        sid_arg: None,
    };
    let mut operands = Vec::new();
    let mut idx = 0usize;
    let mut end_opts = false;

    while idx < args.len() {
        let arg = args[idx];
        if !end_opts && arg == b"--" {
            end_opts = true;
            idx += 1;
            continue;
        }
        if !end_opts && arg.len() > 1 && arg[0] == b'-' {
            let mut j = 1usize;
            while j < arg.len() {
                let c = arg[j];
                match c {
                    b'a' => opts.a_flag = true,
                    b'e' => opts.e_flag = true,
                    b'l' => opts.l_flag = true,
                    b'r' => {
                        opts.sid_arg = Some(&arg[j + 1..]);
                        break;
                    }
                    b'c' | b'd' => {
                        let val = if j + 1 < arg.len() {
                            &arg[j + 1..]
                        } else {
                            idx += 1;
                            if idx >= args.len() {
                                let msg = format!("option requires an argument -- '{}'", c as char);
                                emit_diag(sys, program_name, None, msg.as_bytes());
                                return Err(1);
                            }
                            args[idx]
                        };
                        if c == b'c' {
                            opts.cutoff = Some(val);
                        } else {
                            opts.dataspec = Some(val);
                        }
                        break;
                    }
                    _ => {
                        let msg = format!("invalid option -- '{}'", c as char);
                        emit_diag(sys, program_name, None, msg.as_bytes());
                        return Err(1);
                    }
                }
                j += 1;
            }
        } else {
            operands.push(arg);
        }
        idx += 1;
    }
    Ok((opts, operands))
}

fn push_seq_list(out: &mut Vec<u8>, seqs: &[u32]) {
    for (idx, &s) in seqs.iter().enumerate() {
        if idx > 0 {
            out.push(b' ');
        }
        out.extend_from_slice(format!("{s}").as_bytes());
    }
}

fn push_lines_multiline(out: &mut Vec<u8>, lines: &[Vec<u8>]) {
    for l in lines {
        out.extend_from_slice(l);
        out.push(b'\n');
    }
}

fn format_prs_spec(spec: &[u8], sfile: &SccsFile, d: &DeltaEntry, path: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0usize;
    let dp: Vec<&[u8]> = d.date.split(|&b| b == b'/').collect();
    let tp: Vec<&[u8]> = d.time.split(|&b| b == b':').collect();
    let dy = dp.first().copied().unwrap_or(b"00");
    let dm = dp.get(1).copied().unwrap_or(b"00");
    let dd = dp.get(2).copied().unwrap_or(b"00");
    let th = tp.first().copied().unwrap_or(b"00");
    let tm = tp.get(1).copied().unwrap_or(b"00");
    let ts = tp.get(2).copied().unwrap_or(b"00");
    let yes_no = |b: bool| if b { &b"yes"[..] } else { &b"no"[..] };

    while i < spec.len() {
        if spec[i] == b'\\' && i + 1 < spec.len() {
            match spec[i + 1] {
                b'n' => {
                    out.push(b'\n');
                    i += 2;
                    continue;
                }
                b't' => {
                    out.push(b'\t');
                    i += 2;
                    continue;
                }
                _ => {}
            }
        }
        if spec[i] == b':' {
            if let Some(rel_end) = spec[i + 1..].iter().position(|&b| b == b':') {
                let kw = &spec[i + 1..i + 1 + rel_end];
                let mut matched = true;
                match kw {
                    b"Dt" => {
                        out.push(d.dtype);
                        out.push(b' ');
                        out.extend_from_slice(&d.sid.format_bytes());
                        out.push(b' ');
                        out.extend_from_slice(&d.date);
                        out.push(b' ');
                        out.extend_from_slice(&d.time);
                        out.push(b' ');
                        out.extend_from_slice(&d.pgmr);
                        out.extend_from_slice(format!(" {} {}", d.seqno, d.pred_seqno).as_bytes());
                    }
                    b"DL" => out.extend_from_slice(
                        format!("{:05}/{:05}/{:05}", d.inserted, d.deleted, d.unchanged).as_bytes(),
                    ),
                    b"Li" => out.extend_from_slice(format!("{:05}", d.inserted).as_bytes()),
                    b"Ld" => out.extend_from_slice(format!("{:05}", d.deleted).as_bytes()),
                    b"Lu" => out.extend_from_slice(format!("{:05}", d.unchanged).as_bytes()),
                    b"DT" => out.push(d.dtype),
                    b"I" => out.extend_from_slice(&d.sid.format_bytes()),
                    b"R" => out.extend_from_slice(format!("{}", d.sid.rel).as_bytes()),
                    b"L" => out.extend_from_slice(format!("{}", d.sid.lev).as_bytes()),
                    b"B" => out.extend_from_slice(format!("{}", d.sid.br).as_bytes()),
                    b"S" => out.extend_from_slice(format!("{}", d.sid.seq).as_bytes()),
                    b"D" => out.extend_from_slice(&d.date),
                    b"Dy" => out.extend_from_slice(dy),
                    b"Dm" => out.extend_from_slice(dm),
                    b"Dd" => out.extend_from_slice(dd),
                    b"T" => out.extend_from_slice(&d.time),
                    b"Th" => out.extend_from_slice(th),
                    b"Tm" => out.extend_from_slice(tm),
                    b"Ts" => out.extend_from_slice(ts),
                    b"P" => out.extend_from_slice(&d.pgmr),
                    b"DS" => out.extend_from_slice(format!("{}", d.seqno).as_bytes()),
                    b"DP" => out.extend_from_slice(format!("{}", d.pred_seqno).as_bytes()),
                    b"DI" => {
                        push_seq_list(&mut out, &d.included);
                        out.push(b'/');
                        push_seq_list(&mut out, &d.excluded);
                        out.push(b'/');
                        push_seq_list(&mut out, &d.ignored);
                    }
                    b"Dn" => push_seq_list(&mut out, &d.included),
                    b"Dx" => push_seq_list(&mut out, &d.excluded),
                    b"Dg" => push_seq_list(&mut out, &d.ignored),
                    b"MR" => push_lines_multiline(&mut out, &d.mrs),
                    b"C" => push_lines_multiline(&mut out, &d.comments),
                    b"UN" => push_lines_multiline(&mut out, &sfile.users),
                    b"FL" => {
                        for f in &sfile.flags {
                            out.push(f.key);
                            if let Some(v) = &f.val {
                                out.push(b' ');
                                out.extend_from_slice(v);
                            }
                            out.push(b'\n');
                        }
                    }
                    b"Y" => out.extend_from_slice(sfile.type_flag()),
                    b"MF" => out.extend_from_slice(yes_no(sfile.get_flag(b'v').is_some())),
                    b"MP" => {
                        if let Some(v) = sfile.get_flag(b'v').and_then(|f| f.val.as_deref()) {
                            out.extend_from_slice(v);
                        }
                    }
                    b"KF" => out.extend_from_slice(yes_no(sfile.get_flag(b'i').is_some())),
                    b"BF" => out.extend_from_slice(yes_no(sfile.get_flag(b'b').is_some())),
                    b"J" => out.extend_from_slice(yes_no(sfile.get_flag(b'j').is_some())),
                    b"LK" => {
                        if let Some(v) = sfile.get_flag(b'l').and_then(|f| f.val.as_deref()) {
                            out.extend_from_slice(v);
                        }
                    }
                    b"Q" => {
                        if let Some(v) = sfile.get_flag(b'q').and_then(|f| f.val.as_deref()) {
                            out.extend_from_slice(v);
                        }
                    }
                    b"M" => out.extend_from_slice(sfile.module_name(path)),
                    b"FB" => out.extend_from_slice(format!("{}", sfile.floor_rel()).as_bytes()),
                    b"CB" => out.extend_from_slice(format!("{}", sfile.ceiling_rel()).as_bytes()),
                    b"Ds" => {
                        if let Some(v) = sfile.get_flag(b'd').and_then(|f| f.val.as_deref()) {
                            out.extend_from_slice(v);
                        }
                    }
                    b"ND" => out.extend_from_slice(yes_no(sfile.get_flag(b'n').is_some())),
                    b"FD" => push_lines_multiline(&mut out, &sfile.comments_text),
                    b"BD" => {
                        for bl in &sfile.body {
                            match bl {
                                BodyLine::Insert(s) => out.extend_from_slice(format!("\x01I {s}\n").as_bytes()),
                                BodyLine::Delete(s) => out.extend_from_slice(format!("\x01D {s}\n").as_bytes()),
                                BodyLine::End(s) => out.extend_from_slice(format!("\x01E {s}\n").as_bytes()),
                                BodyLine::Text(t) => {
                                    out.extend_from_slice(t);
                                    out.push(b'\n');
                                }
                            }
                        }
                    }
                    b"GB" => {
                        let applied = compute_applied_set(sfile, d.seqno, &[], &[], None);
                        for l in reconstruct_body(sfile, &applied.applied) {
                            out.extend_from_slice(&l.text);
                            out.push(b'\n');
                        }
                    }
                    b"W" => {
                        out.extend_from_slice(b"@(#)");
                        out.extend_from_slice(sfile.module_name(path));
                        out.push(b'\t');
                        out.extend_from_slice(&d.sid.format_bytes());
                    }
                    b"A" => {
                        out.extend_from_slice(b"@(#)");
                        out.extend_from_slice(sfile.type_flag());
                        out.push(b' ');
                        out.extend_from_slice(sfile.module_name(path));
                        out.push(b' ');
                        out.extend_from_slice(&d.sid.format_bytes());
                        out.extend_from_slice(b"@(#)");
                    }
                    b"Z" => out.extend_from_slice(b"@(#)"),
                    b"F" => out.extend_from_slice(basename_bytes(path)),
                    b"PN" => out.extend_from_slice(path),
                    _ => matched = false,
                }
                if matched {
                    i += 2 + rel_end;
                    continue;
                }
            }
        }
        out.push(spec[i]);
        i += 1;
    }
    out
}

pub fn run_prs(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let (opts, operands) = match parse_prs_args(program_name, args, sys) {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    if operands.is_empty() {
        emit_diag(sys, program_name, None, b"missing file operand");
        return 1;
    }
    let cutoff_ts = if let Some(cstr) = opts.cutoff {
        match SccsTimestamp::from_cutoff(cstr) {
            Some(ts) => Some(ts),
            None => {
                emit_diag(sys, program_name, None, b"bad cutoff date-time");
                return 1;
            }
        }
    } else {
        None
    };

    let (paths, _) = match expand_sccs_operands(&operands, sys) {
        Ok(v) => v,
        Err(e) => {
            emit_diag(sys, program_name, Some(e), b"stdin");
            return 1;
        }
    };

    let mut rc = 0;
    for path in paths {
        if !is_s_file_name(&path) {
            emit_diag(sys, program_name, None, b"not an SCCS file name");
            rc = 1;
            continue;
        }
        let raw = match sys.read_file(&path) {
            Ok(b) => b,
            Err(e) => {
                emit_diag(sys, program_name, Some(e), &path);
                rc = 1;
                continue;
            }
        };
        let sfile = match SccsFile::parse(&raw) {
            Ok(sf) => sf,
            Err(msg) => {
                emit_diag(sys, program_name, None, msg);
                rc = 1;
                continue;
            }
        };

        let candidates: Vec<&DeltaEntry> = sfile
            .deltas
            .iter()
            .filter(|d| opts.a_flag || d.dtype == b'D')
            .collect();

        let selected: Vec<&DeltaEntry> = if let Some(sid_raw) = opts.sid_arg {
            let target_seq = if sid_raw.is_empty() {
                candidates.iter().map(|d| d.seqno).max()
            } else if let Some(sid) = Sid::parse_exact(sid_raw) {
                candidates.iter().find(|d| d.sid == sid).map(|d| d.seqno)
            } else {
                None
            };
            let Some(tseq) = target_seq else {
                emit_diag(sys, program_name, None, b"nonexistent SID");
                rc = 1;
                continue;
            };
            if opts.e_flag && opts.l_flag {
                candidates
            } else if opts.e_flag {
                candidates.into_iter().filter(|d| d.seqno <= tseq).collect()
            } else if opts.l_flag {
                candidates.into_iter().filter(|d| d.seqno >= tseq).collect()
            } else {
                candidates.into_iter().filter(|d| d.seqno == tseq).collect()
            }
        } else if let Some(cut) = cutoff_ts {
            candidates
                .into_iter()
                .filter(|d| {
                    let Some(ts) = d.timestamp() else {
                        return false;
                    };
                    if opts.l_flag && !opts.e_flag {
                        ts >= cut
                    } else {
                        ts <= cut
                    }
                })
                .collect()
        } else {
            candidates
        };

        let mut out = Vec::new();
        if opts.dataspec.is_none() && opts.sid_arg.is_none() {
            out.extend_from_slice(&path);
            out.extend_from_slice(b":\n\n");
        }
        let spec = opts
            .dataspec
            .unwrap_or(b":Dt:\t:DL:\nMRs:\n:MR:COMMENTS:\n:C:\n");
        for d in selected {
            out.extend_from_slice(&format_prs_spec(spec, &sfile, d, &path));
            if opts.dataspec.is_some() && !out.ends_with(b"\n") {
                out.push(b'\n');
            }
        }
        if write_stdout_checked(sys, program_name, &out, 1).is_err() {
            return 1;
        }
    }

    finish_stdout(sys, program_name, rc, 1)
}

// ---------------------------------------------------------------------------
// 5. `rmdel`
// ---------------------------------------------------------------------------

fn parse_sid_only_args<'a>(
    program_name: &[u8],
    args: &'a [&'a [u8]],
    allow_n_s: bool,
    sys: &mut dyn Sys,
) -> Result<(bool, bool, Option<&'a [u8]>, Vec<&'a [u8]>), i32> {
    let mut n_flag = false;
    let mut s_flag = false;
    let mut sid_arg: Option<&'a [u8]> = None;
    let mut operands = Vec::new();
    let mut idx = 0usize;
    let mut end_opts = false;

    while idx < args.len() {
        let arg = args[idx];
        if !end_opts && arg == b"--" {
            end_opts = true;
            idx += 1;
            continue;
        }
        if !end_opts && arg.len() > 1 && arg[0] == b'-' {
            let mut j = 1usize;
            while j < arg.len() {
                let c = arg[j];
                match c {
                    b'n' if allow_n_s => n_flag = true,
                    b's' if allow_n_s => s_flag = true,
                    b'r' => {
                        let val = if j + 1 < arg.len() {
                            &arg[j + 1..]
                        } else {
                            idx += 1;
                            if idx >= args.len() {
                                emit_diag(sys, program_name, None, b"option requires an argument -- 'r'");
                                return Err(1);
                            }
                            args[idx]
                        };
                        sid_arg = Some(val);
                        break;
                    }
                    _ => {
                        let msg = format!("invalid option -- '{}'", c as char);
                        emit_diag(sys, program_name, None, msg.as_bytes());
                        return Err(1);
                    }
                }
                j += 1;
            }
        } else {
            operands.push(arg);
        }
        idx += 1;
    }
    Ok((n_flag, s_flag, sid_arg, operands))
}

fn strip_delta_from_body(body: Vec<BodyLine>, seqno: u32) -> Vec<BodyLine> {
    let mut out = Vec::with_capacity(body.len());
    let mut skip_depth = 0usize;
    for bl in body {
        match bl {
            BodyLine::Insert(s) if s == seqno => {
                skip_depth += 1;
            }
            BodyLine::End(s) if s == seqno && skip_depth > 0 => {
                skip_depth -= 1;
            }
            BodyLine::Delete(s) if s == seqno => {}
            BodyLine::End(s) if s == seqno => {}
            other => {
                if skip_depth == 0 {
                    out.push(other);
                }
            }
        }
    }
    out
}

pub fn run_rmdel(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let (_, _, sid_opt, operands) = match parse_sid_only_args(program_name, args, false, sys) {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    let Some(sid_bytes) = sid_opt else {
        emit_diag(sys, program_name, None, b"missing -r SID option");
        return 1;
    };
    let Some(target_sid) = Sid::parse_exact(sid_bytes) else {
        emit_diag(sys, program_name, None, b"invalid SID");
        return 1;
    };
    if operands.is_empty() {
        emit_diag(sys, program_name, None, b"missing file operand");
        return 1;
    }
    let (paths, _) = match expand_sccs_operands(&operands, sys) {
        Ok(v) => v,
        Err(e) => {
            emit_diag(sys, program_name, Some(e), b"stdin");
            return 1;
        }
    };

    let login = current_login(sys);
    let euid = sys.geteuid();
    let mut rc = 0;

    for path in paths {
        if !is_s_file_name(&path) {
            emit_diag(sys, program_name, None, b"not an SCCS file name");
            rc = 1;
            continue;
        }
        let raw = match sys.read_file(&path) {
            Ok(b) => b,
            Err(e) => {
                emit_diag(sys, program_name, Some(e), &path);
                rc = 1;
                continue;
            }
        };
        let mut sfile = match SccsFile::parse(&raw) {
            Ok(sf) => sf,
            Err(msg) => {
                emit_diag(sys, program_name, None, msg);
                rc = 1;
                continue;
            }
        };

        let p_path = sccs_aux_path(&path, b'p');
        let p_entries = match read_pfile(sys, &p_path) {
            Ok(p) => p,
            Err(msg) => {
                emit_diag(sys, program_name, None, msg);
                rc = 1;
                continue;
            }
        };
        if p_entries
            .iter()
            .any(|p| p.old_sid == target_sid || p.new_sid == target_sid)
        {
            emit_diag(sys, program_name, None, b"SID is currently being edited");
            rc = 1;
            continue;
        }

        let Some(target_idx) = sfile
            .deltas
            .iter()
            .position(|d| d.dtype == b'D' && d.sid == target_sid)
        else {
            emit_diag(sys, program_name, None, b"nonexistent SID");
            rc = 1;
            continue;
        };

        let target_seq = sfile.deltas[target_idx].seqno;
        let target_pgmr = sfile.deltas[target_idx].pgmr.clone();

        // Authorization check: author, file owner, directory owner, or root
        let dir = dirname_bytes(&path);
        let dir_check = if dir.is_empty() { b"." } else { dir };
        let file_owner = sys.stat(&path, true).map(|s| s.uid == euid).unwrap_or(false);
        let dir_owner = sys.stat(dir_check, true).map(|s| s.uid == euid).unwrap_or(false);
        if euid != 0 && login != target_pgmr && !file_owner && !dir_owner {
            emit_diag(sys, program_name, None, b"not authorized to remove delta");
            rc = 1;
            continue;
        }

        // Check leaf status on its branch
        let has_successor = sfile
            .deltas
            .iter()
            .any(|d| d.dtype == b'D' && d.pred_seqno == target_seq)
            || if target_sid.is_trunk() {
                has_trunk_successor(&sfile.active_deltas(), target_sid.rel, target_sid.lev)
            } else {
                let ms = max_seq_in_branch(
                    &sfile.active_deltas(),
                    target_sid.rel,
                    target_sid.lev,
                    target_sid.br,
                )
                .unwrap_or(target_sid.seq);
                target_sid.seq < ms
            };
        if has_successor {
            emit_diag(sys, program_name, None, b"cannot remove non-leaf delta");
            rc = 1;
            continue;
        }

        sfile.deltas[target_idx].dtype = b'R';
        let old_body = core::mem::take(&mut sfile.body);
        sfile.body = strip_delta_from_body(old_body, target_seq);

        let Ok(z_path) = acquire_z_lock(sys, &path) else {
            emit_diag(sys, program_name, None, b"cannot create lock file");
            rc = 1;
            continue;
        };
        let wr = write_s_file_atomic(sys, &path, &mut sfile);
        release_z_lock(sys, &z_path);
        if let Err(e) = wr {
            emit_diag(sys, program_name, Some(e), &path);
            rc = 1;
        }
    }
    rc
}

// ---------------------------------------------------------------------------
// 6. `sact`
// ---------------------------------------------------------------------------

pub fn run_sact(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut operands = Vec::new();
    let mut end_opts = false;
    for &arg in args {
        if !end_opts && arg == b"--" {
            end_opts = true;
            continue;
        }
        if !end_opts && arg.len() > 1 && arg[0] == b'-' {
            emit_diag(sys, program_name, None, b"invalid option");
            return 1;
        }
        operands.push(arg);
    }
    if operands.is_empty() {
        emit_diag(sys, program_name, None, b"missing file operand");
        return 1;
    }

    let (paths, multi) = match expand_sccs_operands(&operands, sys) {
        Ok(v) => v,
        Err(e) => {
            emit_diag(sys, program_name, Some(e), b"stdin");
            return 1;
        }
    };

    let mut rc = 0;
    for path in paths {
        if !is_s_file_name(&path) {
            emit_diag(sys, program_name, None, b"not an SCCS file name");
            rc = 1;
            continue;
        }
        if let Err(e) = sys.read_file(&path) {
            emit_diag(sys, program_name, Some(e), &path);
            rc = 1;
            continue;
        }
        let p_path = sccs_aux_path(&path, b'p');
        let entries = match read_pfile(sys, &p_path) {
            Ok(v) => v,
            Err(msg) => {
                emit_diag(sys, program_name, None, msg);
                rc = 1;
                continue;
            }
        };
        if entries.is_empty() {
            continue;
        }
        let mut out = Vec::new();
        if multi {
            out.push(b'\n');
            out.extend_from_slice(&path);
            out.extend_from_slice(b":\n");
        }
        for e in entries {
            out.extend_from_slice(&e.old_sid.format_bytes());
            out.push(b' ');
            out.extend_from_slice(&e.new_sid.format_bytes());
            out.push(b' ');
            out.extend_from_slice(&e.login);
            out.push(b' ');
            out.extend_from_slice(&e.date);
            out.push(b' ');
            out.extend_from_slice(&e.time);
            out.push(b'\n');
        }
        if write_stdout_checked(sys, program_name, &out, 1).is_err() {
            return 1;
        }
    }
    finish_stdout(sys, program_name, rc, 1)
}

// ---------------------------------------------------------------------------
// 7. `unget`
// ---------------------------------------------------------------------------

pub fn run_unget(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let (n_flag, s_flag, sid_opt, operands) =
        match parse_sid_only_args(program_name, args, true, sys) {
            Ok(v) => v,
            Err(rc) => return rc,
        };
    if operands.is_empty() {
        emit_diag(sys, program_name, None, b"missing file operand");
        return 1;
    }
    let req_sid = if let Some(s) = sid_opt {
        match Sid::parse_exact(s) {
            Some(parsed) => Some(parsed),
            None => {
                emit_diag(sys, program_name, None, b"invalid SID");
                return 1;
            }
        }
    } else {
        None
    };

    let (paths, multi) = match expand_sccs_operands(&operands, sys) {
        Ok(v) => v,
        Err(e) => {
            emit_diag(sys, program_name, Some(e), b"stdin");
            return 1;
        }
    };

    let login = current_login(sys);
    let mut rc = 0;

    for path in paths {
        if !is_s_file_name(&path) {
            emit_diag(sys, program_name, None, b"not an SCCS file name");
            rc = 1;
            continue;
        }
        if let Err(e) = sys.read_file(&path) {
            emit_diag(sys, program_name, Some(e), &path);
            rc = 1;
            continue;
        }
        let p_path = sccs_aux_path(&path, b'p');
        let mut p_entries = match read_pfile(sys, &p_path) {
            Ok(p) => p,
            Err(msg) => {
                emit_diag(sys, program_name, None, msg);
                rc = 1;
                continue;
            }
        };

        let matches: Vec<usize> = p_entries
            .iter()
            .enumerate()
            .filter(|(_, p)| {
                if p.login != login {
                    return false;
                }
                if let Some(target) = req_sid {
                    p.new_sid == target || p.old_sid == target
                } else {
                    true
                }
            })
            .map(|(i, _)| i)
            .collect();

        if matches.is_empty() {
            emit_diag(sys, program_name, None, b"no matching p-file entry");
            rc = 1;
            continue;
        }
        if matches.len() > 1 {
            emit_diag(sys, program_name, None, b"ambiguous p-file entry; specify -r SID");
            rc = 1;
            continue;
        }
        let removed = p_entries.remove(matches[0]);
        if let Err(e) = write_pfile(sys, &p_path, &p_entries) {
            emit_diag(sys, program_name, Some(e), &p_path);
            rc = 1;
            continue;
        }
        if !n_flag {
            let _ = sys.unlink(gfile_basename(&path));
        }
        if !s_flag {
            let mut out = Vec::new();
            if multi {
                out.push(b'\n');
                out.extend_from_slice(&path);
                out.extend_from_slice(b":\n");
            }
            out.extend_from_slice(&removed.new_sid.format_bytes());
            out.push(b'\n');
            if write_stdout_checked(sys, program_name, &out, 1).is_err() {
                return 1;
            }
        }
    }
    finish_stdout(sys, program_name, rc, 1)
}

// ---------------------------------------------------------------------------
// 8. `val`
// ---------------------------------------------------------------------------

const VAL_MISSING_FILE: i32 = 0x80;
const VAL_BAD_OPTION: i32 = 0x40;
const VAL_CORRUPT: i32 = 0x20;
const VAL_CANNOT_OPEN: i32 = 0x10;
const VAL_SID_INVALID: i32 = 0x08;
const VAL_SID_NONEXIST: i32 = 0x04;
const VAL_Y_MISMATCH: i32 = 0x02;
const VAL_M_MISMATCH: i32 = 0x01;

fn val_single_invocation(
    args: &[&[u8]],
    sys: &mut dyn Sys,
    line_hdr: Option<&[u8]>,
) -> i32 {
    let mut s_flag = false;
    let mut m_arg: Option<&[u8]> = None;
    let mut r_arg: Option<&[u8]> = None;
    let mut y_arg: Option<&[u8]> = None;
    let mut operands: Vec<&[u8]> = Vec::new();

    let mut code = 0i32;
    let mut idx = 0usize;
    let mut end_opts = false;
    let mut seen_s = false;
    let mut seen_m = false;
    let mut seen_r = false;
    let mut seen_y = false;

    while idx < args.len() {
        let arg = args[idx];
        if !end_opts && arg == b"--" {
            end_opts = true;
            idx += 1;
            continue;
        }
        if !end_opts && arg.len() > 1 && arg[0] == b'-' {
            let mut j = 1usize;
            while j < arg.len() {
                let c = arg[j];
                match c {
                    b's' => {
                        if seen_s {
                            code |= VAL_BAD_OPTION;
                        }
                        seen_s = true;
                        s_flag = true;
                    }
                    b'm' | b'r' | b'y' => {
                        let val = if j + 1 < arg.len() {
                            &arg[j + 1..]
                        } else {
                            idx += 1;
                            if idx >= args.len() {
                                code |= VAL_BAD_OPTION;
                                break;
                            }
                            args[idx]
                        };
                        match c {
                            b'm' => {
                                if seen_m { code |= VAL_BAD_OPTION; }
                                seen_m = true;
                                m_arg = Some(val);
                            }
                            b'r' => {
                                if seen_r { code |= VAL_BAD_OPTION; }
                                seen_r = true;
                                r_arg = Some(val);
                            }
                            b'y' => {
                                if seen_y { code |= VAL_BAD_OPTION; }
                                seen_y = true;
                                y_arg = Some(val);
                            }
                            _ => {}
                        }
                        break;
                    }
                    _ => {
                        code |= VAL_BAD_OPTION;
                    }
                }
                j += 1;
            }
        } else {
            operands.push(arg);
        }
        idx += 1;
    }

    if operands.is_empty() {
        code |= VAL_MISSING_FILE;
    }

    if let Some(hdr) = line_hdr {
        if code != 0 && !s_flag {
            let _ = sys.write_stdout(hdr);
            let _ = sys.write_stdout(b"\n");
        }
    }

    if (code & (VAL_MISSING_FILE | VAL_BAD_OPTION)) != 0 && operands.is_empty() {
        return code;
    }

    let mut printed_hdr = false;
    for path in operands {
        let mut fcode = 0i32;
        let mut reason: Option<&[u8]> = None;

        if !is_s_file_name(path) {
            fcode |= VAL_CANNOT_OPEN;
            reason = Some(b"cannot open file or not SCCS");
        } else if let Ok(raw) = sys.read_file(path) {
            match SccsFile::parse(&raw) {
                Err(_) => {
                    fcode |= VAL_CORRUPT;
                    reason = Some(b"corrupted SCCS file");
                }
                Ok(sfile) => {
                    if let Some(m_exp) = m_arg {
                        if sfile.module_name(path) != m_exp {
                            fcode |= VAL_M_MISMATCH;
                            reason = Some(b"%M%, -m mismatch");
                        }
                    }
                    if let Some(y_exp) = y_arg {
                        if sfile.type_flag() != y_exp {
                            fcode |= VAL_Y_MISMATCH;
                            reason = Some(b"%Y%, -y mismatch");
                        }
                    }
                    if let Some(r_spec) = r_arg {
                        match SidKind::parse(r_spec) {
                            None | Some(SidKind::Rel(_)) | Some(SidKind::Branch(_, _, _)) => {
                                fcode |= VAL_SID_INVALID;
                                reason = Some(b"SID is invalid or ambiguous");
                            }
                            Some(SidKind::Trunk(r, l)) => {
                                let sid = Sid { rel: r, lev: l, br: 0, seq: 0 };
                                if sfile.find_active_by_sid(sid).is_none() {
                                    fcode |= VAL_SID_NONEXIST;
                                    reason = Some(b"SID does not exist");
                                }
                            }
                            Some(SidKind::FullBranch(r, l, b, s)) => {
                                let sid = Sid { rel: r, lev: l, br: b, seq: s };
                                if sfile.find_active_by_sid(sid).is_none() {
                                    fcode |= VAL_SID_NONEXIST;
                                    reason = Some(b"SID does not exist");
                                }
                            }
                        }
                    }
                }
            }
        } else {
            fcode |= VAL_CANNOT_OPEN;
            reason = Some(b"cannot open file");
        }

        if fcode != 0 && !s_flag {
            if let Some(hdr) = line_hdr {
                if !printed_hdr {
                    let _ = sys.write_stdout(hdr);
                    let _ = sys.write_stdout(b"\n\n");
                    printed_hdr = true;
                }
            }
            let mut msg = Vec::from(&b"    "[..]);
            msg.extend_from_slice(path);
            msg.extend_from_slice(b": ");
            msg.extend_from_slice(reason.unwrap_or(b"error"));
            msg.push(b'\n');
            let _ = sys.write_stdout(&msg);
        }
        code |= fcode;
    }

    code
}

pub fn run_val(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if args.len() == 1 && args[0] == b"-" {
        let stdin_bytes = match read_all_stdin(sys) {
            Ok(b) => b,
            Err(e) => {
                emit_diag(sys, program_name, Some(e), b"standard input");
                return VAL_CANNOT_OPEN;
            }
        };
        let mut total = 0i32;
        for line in split_lines_no_eol(&stdin_bytes).0 {
            let trimmed = trim_ascii_ws(line);
            if trimmed.is_empty() {
                continue;
            }
            let toks: Vec<&[u8]> = trimmed
                .split(|&b| b == b' ' || b == b'\t')
                .filter(|t| !t.is_empty())
                .collect();
            total |= val_single_invocation(&toks, sys, Some(trimmed));
        }
        let _ = sys.flush_stdout();
        return total;
    }

    let code = val_single_invocation(args, sys, None);
    let _ = sys.flush_stdout();
    code
}

// ---------------------------------------------------------------------------
// 9. `what`
// ---------------------------------------------------------------------------

pub fn run_what(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut s_flag = false;
    let mut operands: Vec<&[u8]> = Vec::new();
    let mut end_opts = false;

    for &arg in args {
        if !end_opts && arg == b"--" {
            end_opts = true;
            continue;
        }
        if !end_opts && arg.len() > 1 && arg[0] == b'-' {
            for &c in &arg[1..] {
                if c == b's' {
                    s_flag = true;
                } else {
                    let msg = format!("invalid option -- '{}'", c as char);
                    emit_diag(sys, program_name, None, msg.as_bytes());
                    return 1;
                }
            }
        } else {
            operands.push(arg);
        }
    }

    if operands.is_empty() {
        emit_diag(sys, program_name, None, b"missing file operand");
        return 1;
    }

    let mut found_any = false;
    let mut had_error = false;
    let marker = b"@(#)";

    for path in operands {
        let data = match sys.read_file(path) {
            Ok(d) => d,
            Err(e) => {
                emit_diag(sys, program_name, Some(e), path);
                had_error = true;
                continue;
            }
        };
        let mut out = Vec::new();
        out.extend_from_slice(path);
        out.extend_from_slice(b":\n");
        if write_stdout_checked(sys, program_name, &out, 1).is_err() {
            return 1;
        }

        let mut i = 0usize;
        while i + marker.len() <= data.len() {
            if &data[i..i + marker.len()] == marker {
                let start = i + marker.len();
                let mut end = start;
                while end < data.len() {
                    let b = data[end];
                    if b == b'"' || b == b'>' || b == b'\n' || b == b'\\' || b == 0 {
                        break;
                    }
                    end += 1;
                }
                let mut line = Vec::with_capacity(2 + (end - start));
                line.push(b'\t');
                line.extend_from_slice(&data[start..end]);
                line.push(b'\n');
                if write_stdout_checked(sys, program_name, &line, 1).is_err() {
                    return 1;
                }
                found_any = true;
                if s_flag {
                    break;
                }
                i = end + 1;
            } else {
                i += 1;
            }
        }
    }

    let exit_code = if found_any && !had_error { 0 } else { 1 };
    finish_stdout(sys, program_name, exit_code, 1)
}

// ---------------------------------------------------------------------------
// 10. `sccs` Frontend
// ---------------------------------------------------------------------------

fn resolve_sccs_root(d_opt: Option<&[u8]>, sys: &dyn Sys) -> Option<Vec<u8>> {
    if let Some(d) = d_opt {
        return Some(d.to_vec());
    }
    if let Some(pdir) = sys.env_var(b"PROJECTDIR").filter(|v| !v.is_empty()) {
        if pdir.starts_with(b"/") {
            return Some(pdir);
        }
        if let Ok(passwd) = sys.read_file(b"/etc/passwd") {
            if let Some(rec) = lookup_passwd_by_name(&passwd, &pdir) {
                return Some(rec.dir.to_vec());
            }
        }
    }
    None
}

fn rewrite_sccs_operand(
    op: &[u8],
    d_root: Option<&[u8]>,
    p_dir: &[u8],
    sys: &dyn Sys,
) -> Vec<u8> {
    if op == b"-" {
        return op.to_vec();
    }
    let is_dir = sys.lstat_kind(op) == Ok(FileKind::Dir)
        || sys
            .stat(op, true)
            .map(|st| (st.mode & 0o170000) == 0o040000)
            .unwrap_or(false);
    let mut path = if is_dir || is_s_file_name(op) {
        op.to_vec()
    } else {
        let dir = dirname_bytes(op);
        let base = basename_bytes(op);
        let inserted = if p_dir.ends_with(b"s.") {
            let mut v = p_dir.to_vec();
            v.extend_from_slice(base);
            v
        } else {
            let mut sbase = Vec::with_capacity(2 + base.len());
            sbase.extend_from_slice(b"s.");
            sbase.extend_from_slice(base);
            join_path(p_dir, &sbase)
        };
        join_path(dir, &inserted)
    };
    if let Some(root) = d_root {
        if !path.starts_with(b"/") {
            path = join_path(root, &path);
        }
    }
    path
}

fn sccs_split_cmd_args<'a>(
    cmd: &[u8],
    cmd_args: &'a [&'a [u8]],
) -> (Vec<&'a [u8]>, Vec<&'a [u8]>) {
    let mut opts = Vec::new();
    let mut operands = Vec::new();
    let mut idx = 0usize;
    let mut end_opts = false;

    let takes_next_arg = |c: u8| -> bool {
        match cmd {
            b"admin" => matches!(c, b'a' | b'd' | b'e' | b'f' | b'r'),
            b"delta" => matches!(c, b'g' | b'r'),
            b"get" | b"edit" | b"delget" | b"deledit" | b"diffs" => {
                matches!(c, b'c' | b'i' | b'r' | b'x')
            }
            b"prs" | b"print" => matches!(c, b'c' | b'd'),
            b"rmdel" | b"unget" | b"unedit" | b"fix" => c == b'r',
            b"val" => matches!(c, b'm' | b'r' | b'y'),
            b"info" | b"check" | b"tell" => c == b'u',
            _ => false,
        }
    };

    while idx < cmd_args.len() {
        let arg = cmd_args[idx];
        if !end_opts && arg == b"--" {
            end_opts = true;
            opts.push(arg);
            idx += 1;
            continue;
        }
        if !end_opts && arg.len() > 1 && arg[0] == b'-' {
            opts.push(arg);
            let last_c = arg[arg.len() - 1];
            // Check if option takes a separate argument when not attached
            let mut consumes_next = false;
            for &ch in &arg[1..] {
                if takes_next_arg(ch) {
                    consumes_next = ch == last_c && arg.len() == 2;
                    break;
                }
                if matches!(ch, b'i' | b't' | b'y' | b'm') && cmd == b"admin" {
                    break;
                }
                if matches!(ch, b'y' | b'm') && matches!(cmd, b"delta" | b"delget" | b"deledit") {
                    break;
                }
                if ch == b'r' && matches!(cmd, b"prs" | b"print") {
                    break;
                }
            }
            if consumes_next && idx + 1 < cmd_args.len() {
                idx += 1;
                opts.push(cmd_args[idx]);
            }
        } else {
            operands.push(arg);
        }
        idx += 1;
    }
    (opts, operands)
}

fn sccs_scan_dir_path(d_root: Option<&[u8]>, p_dir: &[u8]) -> Vec<u8> {
    let base = if p_dir.ends_with(b"/s.") {
        &p_dir[..p_dir.len() - 3]
    } else if p_dir == b"s." {
        b"."
    } else {
        p_dir
    };
    if let Some(root) = d_root {
        if !base.starts_with(b"/") {
            return join_path(root, base);
        }
    }
    base.to_vec()
}

fn collect_pfile_status(
    scan_dir: &[u8],
    ignore_branches: bool,
    filter_user: Option<&[u8]>,
    sys: &dyn Sys,
) -> Vec<(Vec<u8>, PEntry)> {
    let mut items = Vec::new();
    let Ok(mut entries) = sys.read_dir(scan_dir) else {
        return items;
    };
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    for (name, _) in entries {
        let Some(gname) = name.strip_prefix(b"p.") else {
            continue;
        };
        if gname.is_empty() {
            continue;
        }
        let p_path = join_path(scan_dir, &name);
        if let Ok(p_ents) = read_pfile(sys, &p_path) {
            for ent in p_ents {
                if ignore_branches && !ent.new_sid.is_trunk() {
                    continue;
                }
                if let Some(u) = filter_user {
                    if ent.login != u {
                        continue;
                    }
                }
                items.push((gname.to_vec(), ent));
            }
        }
    }
    items
}

pub fn run_sccs(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut d_opt: Option<&[u8]> = None;
    let mut p_opt: Option<&[u8]> = None;
    let mut r_opt = false;
    let mut idx = 0usize;

    while idx < args.len() {
        let arg = args[idx];
        if arg == b"--" {
            idx += 1;
            break;
        }
        if !arg.starts_with(b"-") || arg == b"-" {
            break;
        }
        let mut j = 1usize;
        while j < arg.len() {
            match arg[j] {
                b'r' => r_opt = true,
                b'd' | b'p' => {
                    let c = arg[j];
                    let val = if j + 1 < arg.len() {
                        &arg[j + 1..]
                    } else {
                        idx += 1;
                        if idx >= args.len() {
                            let msg = format!("option requires an argument -- '{}'", c as char);
                            emit_diag(sys, program_name, None, msg.as_bytes());
                            return 1;
                        }
                        args[idx]
                    };
                    if c == b'd' {
                        d_opt = Some(val);
                    } else {
                        p_opt = Some(val);
                    }
                    break;
                }
                c => {
                    let msg = format!("invalid option -- '{}'", c as char);
                    emit_diag(sys, program_name, None, msg.as_bytes());
                    return 1;
                }
            }
            j += 1;
        }
        idx += 1;
    }

    if idx >= args.len() {
        emit_diag(sys, program_name, None, b"missing command");
        return 1;
    }
    let cmd = args[idx];
    let cmd_args = &args[idx + 1..];
    if r_opt && (sys.geteuid() != sys.getuid() || sys.getegid() != sys.getgid()) {
        let ruid = sys.getuid();
        let rgid = sys.getgid();
        if sys.getegid() != rgid {
            let gid_res = match sys.setresgid_ids(rgid, rgid, rgid) {
                Err(38) => sys.setgid(rgid),
                other => other,
            };
            if let Err(errno) = gid_res {
                emit_diag(sys, program_name, Some(errno), b"cannot drop group privileges");
                return 1;
            }
        }
        if sys.geteuid() != ruid {
            let uid_res = match sys.setresuid_ids(ruid, ruid, ruid) {
                Err(38) => sys.setuid(ruid),
                other => other,
            };
            if let Err(errno) = uid_res {
                emit_diag(sys, program_name, Some(errno), b"cannot drop user privileges");
                return 1;
            }
        }
        if sys.geteuid() != ruid || sys.getegid() != rgid {
            emit_diag(sys, program_name, None, b"cannot drop privileges");
            return 1;
        }
    }

    let d_root = resolve_sccs_root(d_opt, sys);
    let p_dir = p_opt.unwrap_or(b"SCCS");

    let (opts, operands) = sccs_split_cmd_args(cmd, cmd_args);
    let rewritten: Vec<Vec<u8>> = operands
        .iter()
        .map(|op| rewrite_sccs_operand(op, d_root.as_deref(), p_dir, sys))
        .collect();

    let build_argv = |extra_pre: &[&[u8]], extra_post: &[&[u8]], files: &[Vec<u8>]| -> Vec<Vec<u8>> {
        let mut v = Vec::new();
        for &a in extra_pre {
            v.push(a.to_vec());
        }
        for &o in &opts {
            v.push(o.to_vec());
        }
        for &a in extra_post {
            v.push(a.to_vec());
        }
        for f in files {
            v.push(f.clone());
        }
        v
    };

    match cmd {
        b"admin" | b"delta" | b"get" | b"prs" | b"rmdel" | b"sact" | b"unget" | b"val" => {
            let full = build_argv(&[], &[], &rewritten);
            let refs: Vec<&[u8]> = full.iter().map(|v| v.as_slice()).collect();
            match cmd {
                b"admin" => run_admin(cmd, &refs, sys),
                b"delta" => run_delta(cmd, &refs, sys),
                b"get" => run_get(cmd, &refs, sys),
                b"prs" => run_prs(cmd, &refs, sys),
                b"rmdel" => run_rmdel(cmd, &refs, sys),
                b"sact" => run_sact(cmd, &refs, sys),
                b"unget" => run_unget(cmd, &refs, sys),
                b"val" => run_val(cmd, &refs, sys),
                _ => 1,
            }
        }
        b"edit" => {
            let full = build_argv(&[b"-e"], &[], &rewritten);
            let refs: Vec<&[u8]> = full.iter().map(|v| v.as_slice()).collect();
            run_get(b"get", &refs, sys)
        }
        b"print" => {
            let full = build_argv(&[], &[], &rewritten);
            let refs: Vec<&[u8]> = full.iter().map(|v| v.as_slice()).collect();
            run_prs(b"prs", &refs, sys)
        }
        b"unedit" => {
            let full = build_argv(&[], &[], &rewritten);
            let refs: Vec<&[u8]> = full.iter().map(|v| v.as_slice()).collect();
            run_unget(b"unget", &refs, sys)
        }
        b"what" => {
            let resolved_what: Vec<Vec<u8>> = operands
                .iter()
                .zip(rewritten.iter())
                .map(|(&orig, rw)| {
                    if sys.read_file(rw).is_ok() {
                        rw.clone()
                    } else {
                        orig.to_vec()
                    }
                })
                .collect();
            let full = build_argv(&[], &[], &resolved_what);
            let refs: Vec<&[u8]> = full.iter().map(|v| v.as_slice()).collect();
            run_what(b"what", &refs, sys)
        }
        b"create" => {
            if operands.is_empty() {
                emit_diag(sys, program_name, None, b"missing file operand");
                return 1;
            }
            let scan_dir = sccs_scan_dir_path(d_root.as_deref(), p_dir);
            let _ = mkdir_p(sys, &scan_dir, 0o755);
            let mut rc = 0;
            for (&orig, sfile_path) in operands.iter().zip(rewritten.iter()) {
                let mut i_flag = Vec::from(&b"-i"[..]);
                i_flag.extend_from_slice(orig);
                let mut a_args: Vec<&[u8]> = vec![i_flag.as_slice()];
                a_args.extend(opts.iter().copied());
                a_args.push(sfile_path.as_slice());
                if run_admin(b"admin", &a_args, sys) != 0 {
                    rc = 1;
                    continue;
                }
                let dir = dirname_bytes(orig);
                let base = basename_bytes(orig);
                let mut comma_name = Vec::with_capacity(1 + base.len());
                comma_name.push(b',');
                comma_name.extend_from_slice(base);
                let comma_path = join_path(dir, &comma_name);
                if let Err(e) = sys.rename_noreplace(orig, &comma_path, false) {
                    emit_diag(sys, program_name, Some(e), orig);
                    rc = 1;
                    continue;
                }
                if run_get(b"get", &[b"-s", sfile_path.as_slice()], sys) != 0 {
                    rc = 1;
                }
            }
            rc
        }
        b"delget" | b"deledit" => {
            let mut d_opts = Vec::new();
            let mut g_opts: Vec<&[u8]> = if cmd == b"deledit" { vec![b"-e"] } else { Vec::new() };
            let mut i = 0usize;
            while i < opts.len() {
                let o = opts[i];
                if o.starts_with(b"-m") || o.starts_with(b"-p") || o.starts_with(b"-r")
                    || o.starts_with(b"-y")
                {
                    d_opts.push(o);
                    if (o == b"-r" || o == b"-g") && i + 1 < opts.len() {
                        i += 1;
                        d_opts.push(opts[i]);
                    }
                } else if o == b"-s" {
                    d_opts.push(o);
                    g_opts.push(o);
                } else if o.starts_with(b"-b") || o.starts_with(b"-c") || o.starts_with(b"-e")
                    || o.starts_with(b"-i") || o.starts_with(b"-k") || o.starts_with(b"-l")
                    || o.starts_with(b"-x")
                {
                    g_opts.push(o);
                    if (o == b"-c" || o == b"-i" || o == b"-x") && i + 1 < opts.len() {
                        i += 1;
                        g_opts.push(opts[i]);
                    }
                }
                i += 1;
            }
            let mut d_args: Vec<&[u8]> = d_opts;
            for f in &rewritten {
                d_args.push(f.as_slice());
            }
            let rc = run_delta(b"delta", &d_args, sys);
            if rc != 0 {
                return rc;
            }
            let mut g_args: Vec<&[u8]> = g_opts;
            for f in &rewritten {
                g_args.push(f.as_slice());
            }
            run_get(b"get", &g_args, sys)
        }
        b"info" | b"check" | b"tell" => {
            let mut ignore_branches = false;
            let mut filter_user: Option<Vec<u8>> = None;
            let mut i = 0usize;
            while i < opts.len() {
                let o = opts[i];
                if o == b"-b" {
                    ignore_branches = true;
                } else if o == b"-U" {
                    filter_user = Some(current_login(sys));
                } else if let Some(u) = o.strip_prefix(b"-u") {
                    if !u.is_empty() {
                        filter_user = Some(u.to_vec());
                    } else if i + 1 < opts.len() {
                        i += 1;
                        filter_user = Some(opts[i].to_vec());
                    }
                }
                i += 1;
            }
            let scan_dir = sccs_scan_dir_path(d_root.as_deref(), p_dir);
            let items = collect_pfile_status(&scan_dir, ignore_branches, filter_user.as_deref(), sys);
            if cmd == b"tell" {
                let mut out = Vec::new();
                for (gname, _) in &items {
                    out.extend_from_slice(gname);
                    out.push(b'\n');
                }
                if write_stdout_checked(sys, program_name, &out, 1).is_err() {
                    return 1;
                }
                return finish_stdout(sys, program_name, 0, 1);
            }
            if items.is_empty() {
                if cmd == b"info" {
                    let _ = write_stdout_checked(sys, program_name, b"Nothing being edited\n", 1);
                }
                return 0;
            }
            let mut out = Vec::new();
            for (gname, ent) in &items {
                out.extend_from_slice(gname);
                out.extend_from_slice(b": being edited: ");
                out.extend_from_slice(&ent.format_line());
                out.push(b'\n');
            }
            if write_stdout_checked(sys, program_name, &out, 1).is_err() {
                return 1;
            }
            if cmd == b"check" { 1 } else { 0 }
        }
        b"clean" => {
            let ignore_branches = opts.iter().any(|&o| o == b"-b");
            let scan_dir = sccs_scan_dir_path(d_root.as_deref(), p_dir);
            let edited: BTreeSet<Vec<u8>> =
                collect_pfile_status(&scan_dir, ignore_branches, None, sys)
                    .into_iter()
                    .map(|(g, _)| g)
                    .collect();
            if let Ok(entries) = sys.read_dir(&scan_dir) {
                for (name, _) in entries {
                    if let Some(gname) = name.strip_prefix(b"s.") {
                        if !gname.is_empty() && !edited.contains(gname) {
                            let _ = sys.unlink(gname);
                        }
                    }
                }
            }
            0
        }
        b"fix" => {
            let mut sid_val: Option<&[u8]> = None;
            let mut i = 0usize;
            while i < opts.len() {
                if let Some(s) = opts[i].strip_prefix(b"-r") {
                    if !s.is_empty() {
                        sid_val = Some(s);
                    } else if i + 1 < opts.len() {
                        i += 1;
                        sid_val = Some(opts[i]);
                    }
                }
                i += 1;
            }
            let Some(sid_b) = sid_val else {
                emit_diag(sys, program_name, None, b"fix requires -r SID");
                return 1;
            };
            let Some(target_sid) = Sid::parse_exact(sid_b) else {
                emit_diag(sys, program_name, None, b"invalid SID");
                return 1;
            };
            let mut rc = 0;
            for (&orig, sfile_path) in operands.iter().zip(rewritten.iter()) {
                let Ok(raw) = sys.read_file(sfile_path) else {
                    emit_diag(sys, program_name, Some(2), sfile_path);
                    rc = 1;
                    continue;
                };
                let Ok(sfile) = SccsFile::parse(&raw) else {
                    emit_diag(sys, program_name, None, b"corrupted SCCS file");
                    rc = 1;
                    continue;
                };
                let Some(d) = sfile.find_active_by_sid(target_sid) else {
                    emit_diag(sys, program_name, None, b"nonexistent SID");
                    rc = 1;
                    continue;
                };
                let applied = compute_applied_set(&sfile, d.seqno, &[], &[], None);
                let saved = reconstruct_body(&sfile, &applied.applied);
                let mut saved_bytes = Vec::new();
                for l in saved {
                    saved_bytes.extend_from_slice(&l.text);
                    saved_bytes.push(b'\n');
                }
                let pred_sid = sfile
                    .find_by_seq(d.pred_seqno)
                    .map(|p| p.sid.format_bytes());

                let r_flag = format!("-r{}", core::str::from_utf8(sid_b).unwrap_or(""));
                if run_rmdel(b"rmdel", &[r_flag.as_bytes(), sfile_path.as_slice()], sys) != 0 {
                    rc = 1;
                    continue;
                }
                let g_res = if let Some(ps) = pred_sid {
                    let mut rf = Vec::from(&b"-r"[..]);
                    rf.extend_from_slice(&ps);
                    run_get(b"get", &[b"-e", b"-s", rf.as_slice(), sfile_path.as_slice()], sys)
                } else {
                    run_get(b"get", &[b"-e", b"-s", sfile_path.as_slice()], sys)
                };
                if g_res != 0 {
                    rc = 1;
                    continue;
                }
                let gtarget = gfile_basename(sfile_path);
                let _ = orig;
                if let Err(e) = write_all_file_mode(sys, gtarget, &saved_bytes, 0o644, false) {
                    emit_diag(sys, program_name, Some(e), gtarget);
                    rc = 1;
                }
            }
            rc
        }
        b"diffs" => {
            let mut r_opt: Option<&[u8]> = None;
            let mut c_opt: Option<&[u8]> = None;
            let mut i = 0usize;
            while i < opts.len() {
                let o = opts[i];
                if let Some(v) = o.strip_prefix(b"-r") {
                    if !v.is_empty() {
                        r_opt = Some(v);
                    } else if i + 1 < opts.len() {
                        i += 1;
                        r_opt = Some(opts[i]);
                    }
                } else if let Some(v) = o.strip_prefix(b"-c") {
                    if !v.is_empty() {
                        c_opt = Some(v);
                    } else if i + 1 < opts.len() {
                        i += 1;
                        c_opt = Some(opts[i]);
                    }
                }
                i += 1;
            }
            let cutoff_ts = c_opt.and_then(SccsTimestamp::from_cutoff);
            let mut diff_rc = 0;
            for (&orig, sfile_path) in operands.iter().zip(rewritten.iter()) {
                let Ok(raw) = sys.read_file(sfile_path) else {
                    emit_diag(sys, program_name, Some(2), sfile_path);
                    return 2;
                };
                let Ok(sfile) = SccsFile::parse(&raw) else {
                    emit_diag(sys, program_name, None, b"corrupted SCCS file");
                    return 2;
                };
                let Ok(resolved) = resolve_get_target(&sfile, &[], r_opt, false, false, cutoff_ts)
                else {
                    emit_diag(sys, program_name, None, b"nonexistent SID");
                    return 2;
                };
                let applied = compute_applied_set(&sfile, resolved.retrieved_seq, &[], &[], cutoff_ts);
                let sccs_lines = reconstruct_body(&sfile, &applied.applied);
                let sccs_slices: Vec<&[u8]> = sccs_lines.iter().map(|l| l.text.as_slice()).collect();
                let Ok(cur_bytes) = sys.read_file(orig) else {
                    emit_diag(sys, program_name, Some(2), orig);
                    return 2;
                };
                let cur_slices = split_lines_no_eol(&cur_bytes).0;
                let diff_out = format_normal_diff(&sccs_slices, &cur_slices);
                if !diff_out.is_empty() {
                    diff_rc = 1;
                    if write_stdout_checked(sys, program_name, &diff_out, 2).is_err() {
                        return 2;
                    }
                }
            }
            finish_stdout(sys, program_name, diff_rc, 2)
        }
        _ => {
            emit_diag(sys, program_name, None, b"unknown sccs command");
            1
        }
    }
}

// ---------------------------------------------------------------------------
// 11..13. UUCP Spool & Utilities (`uucp`, `uustat`, `uux`)
// ---------------------------------------------------------------------------

fn resolve_uucp_spool_dir(sys: &mut dyn Sys) -> Result<Vec<u8>, i32> {
    if let Some(env_dir) = sys.env_var(b"RUSTBOX_UUCP_SPOOL").filter(|v| !v.is_empty()) {
        mkdir_p(sys, &env_dir, 0o755)?;
        return Ok(env_dir);
    }
    let var_spool = b"/var/spool/uucp";
    if mkdir_p(sys, var_spool, 0o755).is_ok() {
        return Ok(var_spool.to_vec());
    }
    let tmp_spool = b"/tmp/rustbox-uucp-spool";
    mkdir_p(sys, tmp_spool, 0o755)?;
    Ok(tmp_spool.to_vec())
}

fn local_nodename(sys: &dyn Sys) -> Vec<u8> {
    sys.uname()
        .ok()
        .map(|u| u.nodename)
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| b"localhost".to_vec())
}

fn split_uucp_addr<'a>(spec: &'a [u8], local_node: &[u8]) -> (Option<&'a [u8]>, &'a [u8]) {
    if let Some(pos) = spec.iter().position(|&b| b == b'!') {
        let sys_part = &spec[..pos];
        let path_part = &spec[pos + 1..];
        if sys_part.is_empty() || sys_part == local_node {
            (None, path_part)
        } else {
            (Some(sys_part), path_part)
        }
    } else {
        (None, spec)
    }
}

fn next_job_id(sys: &mut dyn Sys, spool: &[u8], sys_name: &[u8], grade: u8) -> Vec<u8> {
    let mut seq = 1u32;
    if let Ok(entries) = sys.read_dir(spool) {
        for (name, _) in entries {
            if let Some(id) = name.strip_prefix(b"J.") {
                if id.len() >= 4 {
                    if let Some(n) = parse_u32_ascii(&id[id.len() - 4..]) {
                        if n >= seq {
                            seq = n + 1;
                        }
                    }
                }
            }
        }
    }
    let mut prefix: Vec<u8> = sys_name.iter().copied().take(7).collect();
    if prefix.is_empty() {
        prefix.extend_from_slice(b"local");
    }
    let g = if grade.is_ascii_alphanumeric() { grade } else { b'N' };
    let mut id = prefix;
    id.push(g);
    id.extend_from_slice(format!("{seq:04}").as_bytes());
    id
}

#[derive(Clone, Debug)]
struct UucpJob {
    id: Vec<u8>,
    kind: Vec<u8>,
    user: Vec<u8>,
    system: Vec<u8>,
    grade: u8,
    ctime: i64,
    mtime: i64,
    status: Vec<u8>,
    src: Vec<u8>,
    dst: Vec<u8>,
    cmd: Vec<u8>,
}

impl UucpJob {
    fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::new();
        let mut add = |k: &[u8], v: &[u8]| {
            out.extend_from_slice(k);
            out.push(b'=');
            for &b in v {
                if b == b'\n' {
                    out.push(b' ');
                } else {
                    out.push(b);
                }
            }
            out.push(b'\n');
        };
        add(b"id", &self.id);
        add(b"kind", &self.kind);
        add(b"user", &self.user);
        add(b"system", &self.system);
        add(b"grade", &[self.grade]);
        add(b"ctime", format!("{}", self.ctime).as_bytes());
        add(b"mtime", format!("{}", self.mtime).as_bytes());
        add(b"status", &self.status);
        add(b"src", &self.src);
        add(b"dst", &self.dst);
        add(b"cmd", &self.cmd);
        out
    }

    fn parse(raw: &[u8]) -> Option<Self> {
        let mut job = Self {
            id: Vec::new(),
            kind: Vec::new(),
            user: Vec::new(),
            system: Vec::new(),
            grade: b'N',
            ctime: 0,
            mtime: 0,
            status: Vec::new(),
            src: Vec::new(),
            dst: Vec::new(),
            cmd: Vec::new(),
        };
        for line in split_lines_no_eol(raw).0 {
            let Some(eq) = line.iter().position(|&b| b == b'=') else {
                continue;
            };
            let k = &line[..eq];
            let v = &line[eq + 1..];
            match k {
                b"id" => job.id = v.to_vec(),
                b"kind" => job.kind = v.to_vec(),
                b"user" => job.user = v.to_vec(),
                b"system" => job.system = v.to_vec(),
                b"grade" => {
                    if let Some(&g) = v.first() {
                        job.grade = g;
                    }
                }
                b"ctime" => job.ctime = parse_i64_ascii(v).unwrap_or(0),
                b"mtime" => job.mtime = parse_i64_ascii(v).unwrap_or(0),
                b"status" => job.status = v.to_vec(),
                b"src" => job.src = v.to_vec(),
                b"dst" => job.dst = v.to_vec(),
                b"cmd" => job.cmd = v.to_vec(),
                _ => {}
            }
        }
        if job.id.is_empty() { None } else { Some(job) }
    }
}

fn job_file_path(spool: &[u8], jobid: &[u8]) -> Vec<u8> {
    let mut name = Vec::with_capacity(2 + jobid.len());
    name.extend_from_slice(b"J.");
    name.extend_from_slice(jobid);
    join_path(spool, &name)
}

fn data_file_path(spool: &[u8], jobid: &[u8]) -> Vec<u8> {
    let mut name = Vec::with_capacity(2 + jobid.len());
    name.extend_from_slice(b"D.");
    name.extend_from_slice(jobid);
    join_path(spool, &name)
}

fn load_all_jobs(sys: &dyn Sys, spool: &[u8]) -> Vec<UucpJob> {
    let mut jobs = Vec::new();
    let Ok(mut entries) = sys.read_dir(spool) else {
        return jobs;
    };
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    for (name, _) in entries {
        if !name.starts_with(b"J.") {
            continue;
        }
        let p = join_path(spool, &name);
        if let Ok(raw) = sys.read_file(&p) {
            if let Some(j) = UucpJob::parse(&raw) {
                jobs.push(j);
            }
        }
    }
    jobs
}

pub fn run_uucp(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut copy_to_spool = false;
    let mut make_dirs = true;
    let mut print_jobid = false;
    let mut queue_only = false;
    let mut notify_user: Option<&[u8]> = None;
    let mut operands: Vec<&[u8]> = Vec::new();

    let mut idx = 0usize;
    let mut end_opts = false;
    while idx < args.len() {
        let arg = args[idx];
        if !end_opts && arg == b"--" {
            end_opts = true;
            idx += 1;
            continue;
        }
        if !end_opts && arg.len() > 1 && arg[0] == b'-' {
            let mut j = 1usize;
            while j < arg.len() {
                match arg[j] {
                    b'c' => copy_to_spool = false,
                    b'C' => copy_to_spool = true,
                    b'd' => make_dirs = true,
                    b'f' => make_dirs = false,
                    b'g' | b'm' => {}
                    b'j' => print_jobid = true,
                    b'r' => queue_only = true,
                    b'n' => {
                        let val = if j + 1 < arg.len() {
                            &arg[j + 1..]
                        } else {
                            idx += 1;
                            if idx >= args.len() {
                                emit_diag(sys, program_name, None, b"option requires an argument -- 'n'");
                                return 1;
                            }
                            args[idx]
                        };
                        notify_user = Some(val);
                        break;
                    }
                    c => {
                        let msg = format!("invalid option -- '{}'", c as char);
                        emit_diag(sys, program_name, None, msg.as_bytes());
                        return 1;
                    }
                }
                j += 1;
            }
        } else {
            operands.push(arg);
        }
        idx += 1;
    }

    if operands.len() < 2 {
        emit_diag(sys, program_name, None, b"missing source/destination operand");
        return 1;
    }

    let spool = match resolve_uucp_spool_dir(sys) {
        Ok(s) => s,
        Err(e) => {
            emit_diag(sys, program_name, Some(e), b"cannot access uucp spool");
            return 1;
        }
    };

    let sources = &operands[..operands.len() - 1];
    let dst_raw = operands[operands.len() - 1];
    let local_node = local_nodename(sys);
    let login = current_login(sys);
    let now = sys.clock_realtime_sec().unwrap_or(0);
    let (dst_remote, dst_path) = split_uucp_addr(dst_raw, &local_node);
    let _ = notify_user;

    let mut rc = 0;
    let mut printed_ids = Vec::new();

    let sys_target = dst_remote.unwrap_or(&local_node);
    for &src_raw in sources {
        let (src_remote, src_path) = split_uucp_addr(src_raw, &local_node);
        let eff_sys = dst_remote.or(src_remote).unwrap_or(sys_target);
        let jobid = next_job_id(sys, &spool, eff_sys, b'N');

        let mut spool_data_written = false;
        if copy_to_spool && src_remote.is_none() {
            match sys.read_file(src_path) {
                Ok(data) => {
                    let dp = data_file_path(&spool, &jobid);
                    if let Err(e) = write_all_file_mode(sys, &dp, &data, 0o644, false) {
                        emit_diag(sys, program_name, Some(e), &dp);
                        return 1;
                    }
                    spool_data_written = true;
                }
                Err(e) => {
                    emit_diag(sys, program_name, Some(e), src_path);
                    rc = 1;
                    continue;
                }
            }
        }

        let mut job = UucpJob {
            id: jobid.clone(),
            kind: b"uucp".to_vec(),
            user: login.clone(),
            system: eff_sys.to_vec(),
            grade: b'N',
            ctime: now,
            mtime: now,
            status: b"queued".to_vec(),
            src: src_raw.to_vec(),
            dst: dst_raw.to_vec(),
            cmd: Vec::new(),
        };

        if !queue_only {
            if src_remote.is_some() || dst_remote.is_some() {
                emit_diag(sys, program_name, None, b"no communications link to remote system");
                job.status = b"failed".to_vec();
                rc = 1;
            } else {
                let data_res = if spool_data_written {
                    sys.read_file(&data_file_path(&spool, &jobid))
                } else {
                    sys.read_file(src_path)
                };
                match data_res {
                    Err(e) => {
                        emit_diag(sys, program_name, Some(e), src_path);
                        job.status = b"failed".to_vec();
                        rc = 1;
                    }
                    Ok(bytes) => {
                        let dst_is_dir = dst_path.ends_with(b"/")
                            || sources.len() > 1
                            || sys.lstat_kind(dst_path) == Ok(FileKind::Dir)
                            || sys
                                .stat(dst_path, true)
                                .map(|s| (s.mode & 0o170000) == 0o040000)
                                .unwrap_or(false);
                        let final_dst = if dst_is_dir {
                            if make_dirs {
                                if let Err(e) = mkdir_p(sys, dst_path, 0o755) {
                                    emit_diag(sys, program_name, Some(e), dst_path);
                                    job.status = b"failed".to_vec();
                                    rc = 1;
                                    let jp = job_file_path(&spool, &jobid);
                                    let _ = write_all_file_mode(sys, &jp, &job.serialize(), 0o644, false);
                                    continue;
                                }
                            }
                            join_path(dst_path, basename_bytes(src_path))
                        } else {
                            if make_dirs {
                                let parent = dirname_bytes(dst_path);
                                if !parent.is_empty() {
                                    if let Err(e) = mkdir_p(sys, parent, 0o755) {
                                        emit_diag(sys, program_name, Some(e), parent);
                                        job.status = b"failed".to_vec();
                                        rc = 1;
                                        let jp = job_file_path(&spool, &jobid);
                                        let _ = write_all_file_mode(sys, &jp, &job.serialize(), 0o644, false);
                                        continue;
                                    }
                                }
                            }
                            dst_path.to_vec()
                        };
                        let mode = sys.stat(src_path, true).map(|s| s.mode & 0o777).unwrap_or(0o644);
                        if let Err(e) = write_all_file_mode(sys, &final_dst, &bytes, mode, false) {
                            emit_diag(sys, program_name, Some(e), &final_dst);
                            job.status = b"failed".to_vec();
                            rc = 1;
                        } else {
                            job.status = b"done".to_vec();
                        }
                    }
                }
            }
        }

        let jp = job_file_path(&spool, &jobid);
        if let Err(e) = write_all_file_mode(sys, &jp, &job.serialize(), 0o644, false) {
            emit_diag(sys, program_name, Some(e), &jp);
            return 1;
        }
        printed_ids.push(jobid);
    }

    if print_jobid {
        let mut out = Vec::new();
        for id in printed_ids {
            out.extend_from_slice(&id);
            out.push(b'\n');
        }
        if write_stdout_checked(sys, program_name, &out, 1).is_err() {
            return 1;
        }
    }
    finish_stdout(sys, program_name, rc, 1)
}

pub fn run_uustat(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut q_flag = false;
    let mut m_flag = false;
    let mut a_flag = false;
    let mut j_flag = false;
    let mut kill_id: Option<&[u8]> = None;
    let mut rejuv_id: Option<&[u8]> = None;
    let mut sys_filter: Option<&[u8]> = None;
    let mut user_filter: Option<&[u8]> = None;

    let mut idx = 0usize;
    let mut end_opts = false;
    while idx < args.len() {
        let arg = args[idx];
        if !end_opts && arg == b"--" {
            end_opts = true;
            idx += 1;
            continue;
        }
        if !end_opts && arg.len() > 1 && arg[0] == b'-' {
            let mut j = 1usize;
            while j < arg.len() {
                match arg[j] {
                    b'q' => q_flag = true,
                    b'm' => m_flag = true,
                    b'a' => a_flag = true,
                    b'j' => j_flag = true,
                    b'k' | b'r' | b's' | b'u' => {
                        let c = arg[j];
                        let val = if j + 1 < arg.len() {
                            &arg[j + 1..]
                        } else {
                            idx += 1;
                            if idx >= args.len() {
                                let msg = format!("option requires an argument -- '{}'", c as char);
                                emit_diag(sys, program_name, None, msg.as_bytes());
                                return 1;
                            }
                            args[idx]
                        };
                        match c {
                            b'k' => kill_id = Some(val),
                            b'r' => rejuv_id = Some(val),
                            b's' => sys_filter = Some(val),
                            b'u' => user_filter = Some(val),
                            _ => {}
                        }
                        break;
                    }
                    c => {
                        let msg = format!("invalid option -- '{}'", c as char);
                        emit_diag(sys, program_name, None, msg.as_bytes());
                        return 1;
                    }
                }
                j += 1;
            }
        } else {
            emit_diag(sys, program_name, None, b"unexpected operand");
            return 1;
        }
        idx += 1;
    }

    let spool = match resolve_uucp_spool_dir(sys) {
        Ok(s) => s,
        Err(e) => {
            emit_diag(sys, program_name, Some(e), b"cannot access uucp spool");
            return 1;
        }
    };
    let login = current_login(sys);
    let euid = sys.geteuid();

    if let Some(kid) = kill_id {
        let jp = job_file_path(&spool, kid);
        let raw = match sys.read_file(&jp) {
            Ok(b) => b,
            Err(e) => {
                emit_diag(sys, program_name, Some(e), kid);
                return 1;
            }
        };
        let Some(job) = UucpJob::parse(&raw) else {
            emit_diag(sys, program_name, None, b"corrupted job file");
            return 1;
        };
        if euid != 0 && job.user != login {
            emit_diag(sys, program_name, None, b"permission denied");
            return 1;
        }
        if let Err(e) = sys.unlink(&jp) {
            emit_diag(sys, program_name, Some(e), &jp);
            return 1;
        }
        let _ = sys.unlink(&data_file_path(&spool, kid));
        return 0;
    }

    if let Some(rid) = rejuv_id {
        let jp = job_file_path(&spool, rid);
        let raw = match sys.read_file(&jp) {
            Ok(b) => b,
            Err(e) => {
                emit_diag(sys, program_name, Some(e), rid);
                return 1;
            }
        };
        let Some(mut job) = UucpJob::parse(&raw) else {
            emit_diag(sys, program_name, None, b"corrupted job file");
            return 1;
        };
        let now = sys.clock_realtime_sec().unwrap_or(0);
        job.mtime = now;
        if let Err(e) = write_all_file_mode(sys, &jp, &job.serialize(), 0o644, false) {
            emit_diag(sys, program_name, Some(e), &jp);
            return 1;
        }
        let _ = sys.utimensat_path(None, Some(&jp), Some([(now, 0), (now, 0)]), false);
        let dp = data_file_path(&spool, rid);
        if sys.stat(&dp, false).is_ok() {
            let _ = sys.utimensat_path(None, Some(&dp), Some([(now, 0), (now, 0)]), false);
        }
        return 0;
    }

    let jobs = load_all_jobs(sys, &spool);
    if q_flag {
        let mut counts: BTreeMap<Vec<u8>, usize> = BTreeMap::new();
        for job in &jobs {
            if job.status == b"queued" {
                *counts.entry(job.system.clone()).or_insert(0) += 1;
            }
        }
        let mut out = Vec::new();
        for (sys_name, cnt) in counts {
            out.extend_from_slice(&sys_name);
            out.extend_from_slice(format!("\t{cnt}C\n").as_bytes());
        }
        if write_stdout_checked(sys, program_name, &out, 1).is_err() {
            return 1;
        }
        return finish_stdout(sys, program_name, 0, 1);
    }

    if m_flag {
        let mut systems: BTreeSet<Vec<u8>> = BTreeSet::new();
        systems.insert(local_nodename(sys));
        for job in &jobs {
            systems.insert(job.system.clone());
        }
        let mut out = Vec::new();
        let local = local_nodename(sys);
        for s in systems {
            out.extend_from_slice(&s);
            if s == local {
                out.extend_from_slice(b"\tLOCAL\n");
            } else {
                out.extend_from_slice(b"\tNO LINK\n");
            }
        }
        if write_stdout_checked(sys, program_name, &out, 1).is_err() {
            return 1;
        }
        return finish_stdout(sys, program_name, 0, 1);
    }

    let mut out = Vec::new();
    for job in &jobs {
        if let Some(sf) = sys_filter {
            if job.system != sf {
                continue;
            }
        }
        if let Some(uf) = user_filter {
            if job.user != uf {
                continue;
            }
        } else if !a_flag && sys_filter.is_none() && job.user != login {
            continue;
        }
        if j_flag {
            out.extend_from_slice(&job.id);
            out.push(b'\n');
        } else {
            let (y, m, d, hh, mm, _) = unix_to_ymd_hms_utc(job.mtime);
            out.extend_from_slice(&job.id);
            out.extend_from_slice(format!("  {y:04}-{m:02}-{d:02} {hh:02}:{mm:02}  ").as_bytes());
            out.extend_from_slice(&job.system);
            out.push(b' ');
            out.extend_from_slice(&job.user);
            out.push(b' ');
            out.extend_from_slice(&job.status);
            out.push(b' ');
            if !job.cmd.is_empty() {
                out.extend_from_slice(&job.cmd);
            } else {
                out.extend_from_slice(&job.src);
                out.extend_from_slice(b" -> ");
                out.extend_from_slice(&job.dst);
            }
            out.push(b'\n');
        }
    }
    if write_stdout_checked(sys, program_name, &out, 1).is_err() {
        return 1;
    }
    finish_stdout(sys, program_name, 0, 1)
}

fn has_forbidden_uux_redirection(cmd: &[u8]) -> bool {
    let mut in_sq = false;
    let mut in_dq = false;
    let mut i = 0usize;
    while i < cmd.len() {
        let b = cmd[i];
        if b == b'\\' && !in_sq && i + 1 < cmd.len() {
            i += 2;
            continue;
        }
        if b == b'\'' && !in_dq {
            in_sq = !in_sq;
            i += 1;
            continue;
        }
        if b == b'"' && !in_sq {
            in_dq = !in_dq;
            i += 1;
            continue;
        }
        if !in_sq && !in_dq && i + 1 < cmd.len() {
            let pair = [b, cmd[i + 1]];
            if &pair == b">>" || &pair == b"<<" || &pair == b">|" || &pair == b">&" {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn parse_uux_command_string(raw_cmd: &[u8], local_node: &[u8]) -> (Option<Vec<u8>>, Vec<u8>) {
    // Strip leading system! on the command, strip local ! or local_node! prefixes,
    // and unwrap parenthesized output filenames like >!(out) -> >out.
    let mut tokens: Vec<Vec<u8>> = Vec::new();
    let mut cur = Vec::new();
    let mut in_sq = false;
    let mut in_dq = false;
    let mut i = 0usize;
    while i < raw_cmd.len() {
        let b = raw_cmd[i];
        if b == b'\'' && !in_dq {
            in_sq = !in_sq;
            cur.push(b);
        } else if b == b'"' && !in_sq {
            in_dq = !in_dq;
            cur.push(b);
        } else if (b == b' ' || b == b'\t') && !in_sq && !in_dq {
            if !cur.is_empty() {
                tokens.push(core::mem::take(&mut cur));
            }
        } else {
            cur.push(b);
        }
        i += 1;
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }

    let mut target_sys: Option<Vec<u8>> = None;
    let mut resolved = Vec::new();

    for (idx, tok) in tokens.into_iter().enumerate() {
        if idx == 0 {
            if let Some(bang) = tok.iter().position(|&b| b == b'!') {
                let s = &tok[..bang];
                if !s.is_empty() && s != local_node {
                    target_sys = Some(s.to_vec());
                }
                resolved.push(tok[bang + 1..].to_vec());
            } else {
                resolved.push(tok);
            }
            continue;
        }
        // Handle redirection like `>!out`, `>!(out)`, `>(out)`
        let mut t = tok;
        if let Some(after_gt) = t.strip_prefix(b">") {
            let cleaned = if let Some(bang) = after_gt.iter().position(|&b| b == b'!') {
                &after_gt[bang + 1..]
            } else {
                after_gt
            };
            let unwrapped = cleaned
                .strip_prefix(b"(")
                .and_then(|s| s.strip_suffix(b")"))
                .unwrap_or(cleaned);
            let mut rebuilt = Vec::with_capacity(1 + unwrapped.len());
            rebuilt.push(b'>');
            rebuilt.extend_from_slice(unwrapped);
            t = rebuilt;
        } else if let Some(bang) = t.iter().position(|&b| b == b'!') {
            let s = &t[..bang];
            if s.is_empty() || s == local_node {
                t = t[bang + 1..].to_vec();
            }
        }
        resolved.push(t);
    }

    let mut joined = Vec::new();
    for (idx, tok) in resolved.iter().enumerate() {
        if idx > 0 {
            joined.push(b' ');
        }
        joined.extend_from_slice(tok);
    }
    (target_sys, joined)
}

pub fn run_uux(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut print_jobid = false;
    let mut read_stdin_flag = false;
    let mut queue_only = false;
    let mut grade: u8 = b'N';
    let mut status_file: Option<&[u8]> = None;
    let mut operands: Vec<&[u8]> = Vec::new();

    let mut idx = 0usize;
    let mut end_opts = false;
    while idx < args.len() {
        let arg = args[idx];
        if !end_opts && arg == b"--" {
            end_opts = true;
            idx += 1;
            continue;
        }
        if !end_opts && arg.len() > 1 && arg[0] == b'-' {
            let mut j = 1usize;
            while j < arg.len() {
                match arg[j] {
                    b'b' | b'c' | b'C' | b'n' | b'z' => {}
                    b'j' => print_jobid = true,
                    b'p' => read_stdin_flag = true,
                    b'r' => queue_only = true,
                    b'a' | b'g' | b's' | b'x' => {
                        let c = arg[j];
                        let val = if j + 1 < arg.len() {
                            &arg[j + 1..]
                        } else {
                            idx += 1;
                            if idx >= args.len() {
                                let msg = format!("option requires an argument -- '{}'", c as char);
                                emit_diag(sys, program_name, None, msg.as_bytes());
                                return 1;
                            }
                            args[idx]
                        };
                        if c == b'g' {
                            if let Some(&g) = val.first() {
                                grade = g;
                            }
                        } else if c == b's' {
                            status_file = Some(val);
                        }
                        break;
                    }
                    c => {
                        let msg = format!("invalid option -- '{}'", c as char);
                        emit_diag(sys, program_name, None, msg.as_bytes());
                        return 1;
                    }
                }
                j += 1;
            }
        } else {
            if arg == b"-" {
                read_stdin_flag = true;
            } else {
                operands.push(arg);
            }
        }
        idx += 1;
    }

    if operands.is_empty() {
        emit_diag(sys, program_name, None, b"missing command-string operand");
        return 1;
    }

    let mut raw_cmd = Vec::new();
    for (i, &op) in operands.iter().enumerate() {
        if i > 0 {
            raw_cmd.push(b' ');
        }
        raw_cmd.extend_from_slice(op);
    }

    if has_forbidden_uux_redirection(&raw_cmd) {
        emit_diag(sys, program_name, None, b"forbidden redirection operator in uux command");
        return 1;
    }

    let spool = match resolve_uucp_spool_dir(sys) {
        Ok(s) => s,
        Err(e) => {
            emit_diag(sys, program_name, Some(e), b"cannot access uucp spool");
            return 1;
        }
    };

    let local_node = local_nodename(sys);
    let (remote_sys, shell_cmd) = parse_uux_command_string(&raw_cmd, &local_node);
    let eff_sys = remote_sys.as_deref().unwrap_or(&local_node);
    let jobid = next_job_id(sys, &spool, eff_sys, grade);
    let login = current_login(sys);
    let now = sys.clock_realtime_sec().unwrap_or(0);

    let stdin_data = if read_stdin_flag {
        match read_all_stdin(sys) {
            Ok(d) => {
                let dp = data_file_path(&spool, &jobid);
                if let Err(e) = write_all_file_mode(sys, &dp, &d, 0o644, false) {
                    emit_diag(sys, program_name, Some(e), &dp);
                    return 1;
                }
                Some(d)
            }
            Err(e) => {
                emit_diag(sys, program_name, Some(e), b"standard input");
                return 1;
            }
        }
    } else {
        None
    };

    let mut job = UucpJob {
        id: jobid.clone(),
        kind: b"uux".to_vec(),
        user: login,
        system: eff_sys.to_vec(),
        grade,
        ctime: now,
        mtime: now,
        status: b"queued".to_vec(),
        src: Vec::new(),
        dst: Vec::new(),
        cmd: raw_cmd,
    };

    let mut rc = 0;
    if !queue_only {
        if remote_sys.is_some() {
            emit_diag(sys, program_name, None, b"no communications link to remote system");
            job.status = b"failed".to_vec();
            rc = 1;
        } else {
            match sys.fork_exec_stdio(
                b"/bin/sh",
                &[b"sh", b"-c", &shell_cmd],
                None,
                stdin_data.as_deref(),
                true,
                true,
                None,
            ) {
                Ok((code, out_bytes, err_bytes)) => {
                    if !out_bytes.is_empty() && write_stdout_checked(sys, program_name, &out_bytes, 1).is_err() {
                        return 1;
                    }
                    if !err_bytes.is_empty() {
                        emit_stderr(sys, &err_bytes);
                    }
                    rc = code;
                    job.status = if code == 0 {
                        b"done".to_vec()
                    } else {
                        b"failed".to_vec()
                    };
                }
                Err(e) => {
                    emit_diag(sys, program_name, Some(e), b"/bin/sh");
                    job.status = b"failed".to_vec();
                    rc = 1;
                }
            }
        }
    }

    let jp = job_file_path(&spool, &jobid);
    if let Err(e) = write_all_file_mode(sys, &jp, &job.serialize(), 0o644, false) {
        emit_diag(sys, program_name, Some(e), &jp);
        return 1;
    }

    if let Some(sf) = status_file {
        let sline = format!("status={rc}\n");
        let _ = write_all_file_mode(sys, sf, sline.as_bytes(), 0o644, false);
    }

    if print_jobid {
        let mut out = jobid;
        out.push(b'\n');
        if write_stdout_checked(sys, program_name, &out, 1).is_err() {
            return 1;
        }
    }
    finish_stdout(sys, program_name, rc, 1)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::BTreeMap;
    use rustbox_sys::mock::MockSys;
    use rustbox_sys::{
        BlkZoneInfo, FileKind, FileStat, FloppyParam, NetlinkRoute, RtcDateTime, RtcWkalm,
        SchedUclampAttr, StatFsInfo, SyncMode, SyncStep, TermiosState, TimeoutOutcome, UtsName,
        WatchdogDevInfo,
    };

    struct TestSys {
        inner: MockSys,
        fds: BTreeMap<i32, (Vec<u8>, Vec<u8>)>,
        next_fd: i32,
        exec_hook: Option<fn(&[u8], &[&[u8]], Option<&[u8]>) -> (i32, Vec<u8>, Vec<u8>)>,
    }

    impl Default for TestSys {
        fn default() -> Self {
            let mut inner = MockSys::default();
            inner.cwd = b"/work".to_vec();
            inner.dirs.push(b"/work".to_vec());
            inner.dirs.push(b"/tmp".to_vec());
            inner.env.push((b"USER".to_vec(), b"alice".to_vec()));
            inner.now_sec = 1_700_000_000; // 2023-11-14 22:13:20 UTC
            Self {
                inner,
                fds: BTreeMap::new(),
                next_fd: 10,
                exec_hook: None,
            }
        }
    }

    impl Sys for TestSys {
        fn write_stdout(&mut self, data: &[u8]) -> Result<(), i32> { self.inner.write_stdout(data) }
        fn write_stderr(&mut self, data: &[u8]) -> Result<(), i32> { self.inner.write_stderr(data) }
        fn flush_stdout(&mut self) -> Result<(), i32> { self.inner.flush_stdout() }
        fn is_tty(&self, fd: i32) -> bool { self.inner.is_tty(fd) }
        fn tty_name(&self, fd: i32) -> Result<Vec<u8>, i32> { self.inner.tty_name(fd) }
        fn link(&mut self, oldpath: &[u8], newpath: &[u8]) -> Result<(), i32> { self.inner.link(oldpath, newpath) }
        fn unlink(&mut self, path: &[u8]) -> Result<(), i32> {
            self.inner.files.remove(path);
            self.inner.stats.remove(path);
            self.inner.unlink(path)
        }
        fn read_file(&self, path: &[u8]) -> Result<Vec<u8>, i32> { self.inner.read_file(path) }
        fn geteuid(&self) -> u32 { self.inner.geteuid() }
        fn env_vars(&self) -> Vec<(Vec<u8>, Vec<u8>)> { self.inner.env_vars() }
        fn env_var(&self, name: &[u8]) -> Option<Vec<u8>> { self.inner.env_var(name) }
        fn uname(&self) -> Result<UtsName, i32> { self.inner.uname() }
        fn sethostname(&mut self, name: &[u8]) -> Result<(), i32> { self.inner.sethostname(name) }
        fn get_niceness(&self) -> Result<i32, i32> { self.inner.get_niceness() }
        fn set_niceness(&mut self, niceval: i32) -> Result<(), i32> { self.inner.set_niceness(niceval) }
        fn execvp(&mut self, file: &[u8], argv: &[&[u8]]) -> i32 { self.inner.execvp(file, argv) }
        fn nproc(&self, all: bool) -> usize { self.inner.nproc(all) }
        fn readlink(&self, path: &[u8]) -> Result<Vec<u8>, i32> { self.inner.readlink(path) }
        fn lstat_kind(&self, path: &[u8]) -> Result<FileKind, i32> { self.inner.lstat_kind(path) }
        fn getcwd(&self) -> Result<Vec<u8>, i32> { self.inner.getcwd() }
        fn nanosleep(&self, secs: u64, nsecs: u32) -> Result<(), i32> { self.inner.nanosleep(secs, nsecs) }
        fn sync_all(&mut self) { self.inner.sync_all() }
        fn sync_file(&mut self, path: &[u8], mode: SyncMode) -> Result<(), (SyncStep, i32)> { self.inner.sync_file(path, mode) }
        fn clock_realtime_sec(&self) -> Result<i64, i32> { self.inner.clock_realtime_sec() }
        fn process_exists(&self, pid: i32) -> bool { self.inner.process_exists(pid) }
        fn get_umask(&mut self) -> u32 { self.inner.get_umask() }
        fn mkfifo(&mut self, path: &[u8], mode: u32) -> Result<(), i32> { self.inner.mkfifo(path, mode) }
        fn mknod(&mut self, path: &[u8], kind_and_mode: u32, dev: u64) -> Result<(), i32> { self.inner.mknod(path, kind_and_mode, dev) }
        fn lchmod(&mut self, path: &[u8], mode: u32) -> Result<(), i32> { self.inner.lchmod(path, mode) }
        fn read_stdin(&mut self, buf: &mut [u8]) -> Result<usize, i32> { self.inner.read_stdin(buf) }
        fn stat(&self, path: &[u8], follow_symlinks: bool) -> Result<FileStat, i32> { self.inner.stat(path, follow_symlinks) }
        fn statfs_namelen(&self, path: &[u8]) -> Result<usize, i32> { self.inner.statfs_namelen(path) }
        fn getuid(&self) -> u32 { self.inner.getuid() }
        fn getgid(&self) -> u32 { self.inner.getgid() }
        fn getegid(&self) -> u32 { self.inner.getegid() }
        fn getgroups(&self) -> Result<Vec<u32>, i32> { self.inner.getgroups() }
        fn getrandom(&mut self, buf: &mut [u8]) -> Result<(), i32> { self.inner.getrandom(buf) }
        fn create_file_excl(&mut self, path: &[u8], mode: u32) -> Result<(), i32> { self.inner.create_file_excl(path, mode) }
        fn mkdir(&mut self, path: &[u8], mode: u32) -> Result<(), i32> { self.inner.mkdir(path, mode) }
        fn rmdir(&mut self, path: &[u8]) -> Result<(), i32> { self.inner.rmdir(path) }
        fn open_truncate_target(&mut self, path: &[u8], no_create: bool) -> Result<i32, i32> { self.inner.open_truncate_target(path, no_create) }
        fn fstat_fd(&self, fd: i32) -> Result<FileStat, i32> { self.inner.fstat_fd(fd) }
        fn lseek_end(&self, fd: i32) -> Result<i64, i32> { self.inner.lseek_end(fd) }
        fn ftruncate_fd(&mut self, fd: i32, size: i64) -> Result<(), i32> { self.inner.ftruncate_fd(fd, size) }
        fn close_fd(&mut self, fd: i32) -> Result<(), i32> {
            if let Some((path, buf)) = self.fds.remove(&fd) {
                self.inner.files.insert(path, buf);
            }
            Ok(())
        }
        fn execvp_with_env(&mut self, file: &[u8], argv: &[&[u8]], env_overrides: &[(&[u8], &[u8])]) -> i32 {
            self.inner.execvp_with_env(file, argv, env_overrides)
        }
        fn kill_signal(&mut self, pid: i32, sig: i32) -> Result<(), i32> { self.inner.kill_signal(pid, sig) }
        fn ignore_signal(&mut self, sig: i32) { self.inner.ignore_signal(sig) }
        fn open_file_read(&mut self, path: &[u8]) -> Result<i32, i32> { self.inner.open_file_read(path) }
        fn read_fd(&mut self, fd: i32, buf: &mut [u8]) -> Result<usize, i32> { self.inner.read_fd(fd, buf) }
        fn open_write_target(&mut self, path: &[u8], append: bool) -> Result<i32, i32> { self.inner.open_write_target(path, append) }
        fn write_fd(&mut self, fd: i32, data: &[u8]) -> Result<(), i32> {
            if let Some((_, buf)) = self.fds.get_mut(&fd) {
                buf.extend_from_slice(data);
                Ok(())
            } else {
                Err(9)
            }
        }
        fn utimensat_path(&mut self, fd: Option<i32>, path: Option<&[u8]>, times: Option<[(i64, i64); 2]>, no_deref: bool) -> Result<(), i32> {
            self.inner.utimensat_path(fd, path, times, no_deref)
        }
        fn clock_realtime_timespec(&self) -> Result<(i64, i64), i32> { self.inner.clock_realtime_timespec() }
        fn clock_boottime_timespec(&self) -> Result<(i64, i64), i32> { self.inner.clock_boottime_timespec() }
        fn chroot_dir(&mut self, path: &[u8]) -> Result<(), i32> { self.inner.chroot_dir(path) }
        fn chdir(&mut self, path: &[u8]) -> Result<(), i32> { self.inner.chdir(path) }
        fn setuid(&mut self, uid: u32) -> Result<(), i32> { self.inner.setuid(uid) }
        fn setgid(&mut self, gid: u32) -> Result<(), i32> { self.inner.setgid(gid) }
        fn setgroups(&mut self, gids: &[u32]) -> Result<(), i32> { self.inner.setgroups(gids) }
        fn lseek_cur(&self, fd: i32) -> Result<i64, i32> { self.inner.lseek_cur(fd) }
        fn lseek_set(&self, fd: i32, offset: i64) -> Result<i64, i32> { self.inner.lseek_set(fd, offset) }
        fn stdout_is_append(&self) -> bool { self.inner.stdout_is_append() }
        fn run_with_timeout(&mut self, c: &[u8], a: &[&[u8]], t: Option<(u64, u32)>, k: Option<(u64, u32)>, ts: i32, fg: bool, v1: Option<&[u8]>, v2: Option<&[u8]>) -> TimeoutOutcome {
            self.inner.run_with_timeout(c, a, t, k, ts, fg, v1, v2)
        }
        fn linkat_follow(&mut self, oldpath: &[u8], newpath: &[u8], follow_symlinks: bool) -> Result<(), i32> {
            self.inner.linkat_follow(oldpath, newpath, follow_symlinks)
        }
        fn symlink(&mut self, target: &[u8], linkpath: &[u8]) -> Result<(), i32> { self.inner.symlink(target, linkpath) }
        fn rename_noreplace(&mut self, oldpath: &[u8], newpath: &[u8], noreplace: bool) -> Result<(), i32> {
            let r = self.inner.rename_noreplace(oldpath, newpath, noreplace);
            if r.is_ok() {
                if let Some(st) = self.inner.stats.remove(oldpath) {
                    self.inner.stats.insert(newpath.to_vec(), st);
                }
            }
            r
        }
        fn euidaccess(&self, path: &[u8], mode: u32) -> Result<(), i32> { self.inner.euidaccess(path, mode) }
        fn read_dir(&self, path: &[u8]) -> Result<Vec<(Vec<u8>, u8)>, i32> { self.inner.read_dir(path) }
        fn open_shred_write(&mut self, path: &[u8], force: bool) -> Result<i32, i32> { self.inner.open_shred_write(path, force) }
        fn open_dir_readonly(&mut self, path: &[u8]) -> Result<i32, i32> { self.inner.open_dir_readonly(path) }
        fn fsync_fd(&mut self, fd: i32, data_only: bool) -> Result<(), i32> { self.inner.fsync_fd(fd, data_only) }
        fn statfs_info(&self, path: &[u8]) -> Result<StatFsInfo, i32> { self.inner.statfs_info(path) }
        fn chmod_path(&mut self, path: &[u8], mode: u32) -> Result<(), i32> {
            self.inner.chmod_path(path, mode)?;
            if let Some(data) = self.inner.files.get(path) {
                self.inner.stats.insert(path.to_vec(), FileStat {
                    dev: 1, ino: 2, nlink: 1, mode: 0o100000 | (mode & 0o7777), size: data.len() as i64, blksize: 4096, ..Default::default()
                });
            }
            Ok(())
        }
        fn open_dd_output(&mut self, p: &[u8], c: bool, e: bool, t: bool, a: bool) -> Result<i32, i32> { self.inner.open_dd_output(p, c, e, t, a) }
        fn run_filter_pipe(&mut self, s: &[u8], f: &[u8], i: &[u8]) -> Result<i32, i32> { self.inner.run_filter_pipe(s, f, i) }
        fn chown_path(&mut self, p: &[u8], u: Option<u32>, g: Option<u32>, d: bool) -> Result<(), i32> { self.inner.chown_path(p, u, g, d) }
        fn open_nohup_out(&mut self, p: &[u8]) -> Result<i32, i32> { self.inner.open_nohup_out(p) }
        fn dup2_fd(&mut self, o: i32, n: i32) -> Result<(), i32> { self.inner.dup2_fd(o, n) }
        fn cpu_avx_support(&self) -> (bool, bool) { self.inner.cpu_avx_support() }
        fn rename_exchange(&mut self, o: &[u8], n: &[u8]) -> Result<(), i32> { self.inner.rename_exchange(o, n) }
        fn open_create_mode(&mut self, path: &[u8], mode: u32, trunc: bool, excl: bool) -> Result<i32, i32> {
            let _ = self.inner.open_create_mode(path, mode, trunc, excl)?;
            let fd = self.next_fd;
            self.next_fd += 1;
            self.fds.insert(fd, (path.to_vec(), Vec::new()));
            self.inner.stats.insert(path.to_vec(), FileStat {
                dev: 1, ino: 2, nlink: 1, mode: 0o100000 | (mode & 0o7777), size: 0, blksize: 4096, ..Default::default()
            });
            Ok(fd)
        }
        fn execvp_env_full(&mut self, f: &[u8], a: &[&[u8]], e: &[(&[u8], &[u8])], d: &[i32], i: &[i32], b: &[i32]) -> i32 { self.inner.execvp_env_full(f, a, e, d, i, b) }
        fn tcgetattr_fd(&self, fd: i32) -> Result<TermiosState, i32> { self.inner.tcgetattr_fd(fd) }
        fn tcsetattr_fd(&mut self, fd: i32, drain: bool, state: &TermiosState) -> Result<(), i32> { self.inner.tcsetattr_fd(fd, drain, state) }
        fn tiocgwinsz_fd(&self, fd: i32) -> Result<(u16, u16), i32> { self.inner.tiocgwinsz_fd(fd) }
        fn tiocswinsz_fd(&mut self, fd: i32, r: u16, c: u16) -> Result<(), i32> { self.inner.tiocswinsz_fd(fd, r, c) }
        fn fadvise_fd(&mut self, fd: i32, o: i64, l: i64, a: i32) -> Result<(), i32> { self.inner.fadvise_fd(fd, o, l, a) }
        fn reboot_cad(&mut self, hard: bool) -> Result<(), i32> { self.inner.reboot_cad(hard) }
        fn setpgid_self(&mut self, fg: bool) -> Result<(), (&'static [u8], i32)> { self.inner.setpgid_self(fg) }
        fn setsid_exec(&mut self, ff: bool, wc: bool, ct: bool, f: &[u8], a: &[&[u8]]) -> Result<i32, (&'static [u8], i32)> { self.inner.setsid_exec(ff, wc, ct, f, a) }
        fn open_file_rdwr(&mut self, path: &[u8]) -> Result<i32, i32> { self.inner.open_file_rdwr(path) }
        fn pread_fd(&mut self, fd: i32, buf: &mut [u8], offset: i64) -> Result<usize, i32> { self.inner.pread_fd(fd, buf, offset) }
        fn fchmod_fd(&mut self, fd: i32, mode: u32) -> Result<(), i32> { self.inner.fchmod_fd(fd, mode) }
        fn pivot_root_paths(&mut self, n: &[u8], p: &[u8]) -> Result<(), i32> { self.inner.pivot_root_paths(n, p) }
        fn blkpg_part(&mut self, fd: i32, op: i32, pno: i32, s: i64, l: i64) -> Result<(), i32> { self.inner.blkpg_part(fd, op, pno, s, l) }
        fn fsfreeze_fd(&mut self, fd: i32, freeze: bool) -> Result<(), i32> { self.inner.fsfreeze_fd(fd, freeze) }
        fn getpriority_who(&self, w: i32, who: u32) -> Result<i32, i32> { self.inner.getpriority_who(w, who) }
        fn setpriority_who(&mut self, w: i32, who: u32, p: i32) -> Result<(), i32> { self.inner.setpriority_who(w, who, p) }
        fn ioprio_get(&self, w: i32, who: i32) -> Result<i32, i32> { self.inner.ioprio_get(w, who) }
        fn ioprio_set(&mut self, w: i32, who: i32, i: i32) -> Result<(), i32> { self.inner.ioprio_set(w, who, i) }
        fn copy_file_range_fd(&mut self, fi: i32, oi: &mut i64, fo: i32, oo: &mut i64, l: usize) -> Result<usize, i32> { self.inner.copy_file_range_fd(fi, oi, fo, oo, l) }
        fn mount_move(&mut self, s: &[u8], t: &[u8]) -> Result<(), i32> { self.inner.mount_move(s, t) }
        fn umount_flags(&mut self, t: &[u8], f: i32) -> Result<(), i32> { self.inner.umount_flags(t, f) }
        fn cleanup_old_root_if_initramfs(&mut self, cfd: i32) -> Result<(), i32> { self.inner.cleanup_old_root_if_initramfs(cfd) }
        fn execv_direct(&mut self, f: &[u8], a: &[&[u8]]) -> i32 { self.inner.execv_direct(f, a) }
        fn access_exec(&self, p: &[u8]) -> Result<(), i32> { self.inner.access_exec(p) }
        fn raw_ioctl(&mut self, fd: i32, s: bool, rm: i32, bm: u64, bn: u64) -> Result<(u64, u64), i32> { self.inner.raw_ioctl(fd, s, rm, bm, bn) }
        fn floppy_get_prm(&self, fd: i32) -> Result<FloppyParam, i32> { self.inner.floppy_get_prm(fd) }
        fn floppy_format_beg_end(&mut self, fd: i32, b: bool) -> Result<(), i32> { self.inner.floppy_format_beg_end(fd, b) }
        fn floppy_format_track(&mut self, fd: i32, h: u32, t: u32) -> Result<(), i32> { self.inner.floppy_format_track(fd, h, t) }
        fn getpid(&self) -> i32 { self.inner.getpid() }
        fn sched_getaffinity_bytes(&self, p: i32, m: &mut [u8]) -> Result<usize, i32> { self.inner.sched_getaffinity_bytes(p, m) }
        fn sched_setaffinity_bytes(&mut self, p: i32, m: &[u8]) -> Result<(), i32> { self.inner.sched_setaffinity_bytes(p, m) }
        fn sched_getattr_pid(&self, p: i32) -> Result<SchedUclampAttr, i32> { self.inner.sched_getattr_pid(p) }
        fn sched_setattr_pid(&mut self, p: i32, a: &SchedUclampAttr) -> Result<(), i32> { self.inner.sched_setattr_pid(p, a) }
        fn pidfd_open_pid(&self, p: i32) -> Result<i32, i32> { self.inner.pidfd_open_pid(p) }
        fn fstatfs_type(&self, fd: i32) -> Result<u64, i32> { self.inner.fstatfs_type(fd) }
        fn pidfd_ns_ioctl(&self, p: i32, c: u64) -> Result<i32, i32> { self.inner.pidfd_ns_ioctl(p, c) }
        fn timerfd_open_monotonic(&mut self, s: i64, n: i64) -> Result<i32, (&'static [u8], i32)> { self.inner.timerfd_open_monotonic(s, n) }
        fn epoll_create_cloexec(&mut self) -> Result<i32, i32> { self.inner.epoll_create_cloexec() }
        fn epoll_add_in(&mut self, e: i32, f: i32, t: u64) -> Result<(), i32> { self.inner.epoll_add_in(e, f, t) }
        fn epoll_del_fd(&mut self, e: i32, f: i32) -> Result<(), i32> { self.inner.epoll_del_fd(e, f) }
        fn epoll_wait_one(&mut self, e: i32) -> Result<u64, i32> { self.inner.epoll_wait_one(e) }
        fn sysv_shmget(&mut self, k: i32, s: usize, f: i32) -> Result<i32, i32> { self.inner.sysv_shmget(k, s, f) }
        fn sysv_msgget(&mut self, k: i32, f: i32) -> Result<i32, i32> { self.inner.sysv_msgget(k, f) }
        fn sysv_semget(&mut self, k: i32, n: i32, f: i32) -> Result<i32, i32> { self.inner.sysv_semget(k, n, f) }
        fn posix_mq_create(&mut self, n: &[u8], m: u32) -> Result<(), i32> { self.inner.posix_mq_create(n, m) }
        fn swapoff_path(&mut self, p: &[u8]) -> Result<(), i32> { self.inner.swapoff_path(p) }
        fn fcntl_pipe_getsz(&self, fd: i32) -> Result<i32, i32> { self.inner.fcntl_pipe_getsz(fd) }
        fn fcntl_pipe_setsz(&mut self, fd: i32, s: i32) -> Result<i32, i32> { self.inner.fcntl_pipe_setsz(fd, s) }
        fn ioctl_fionread(&self, fd: i32) -> Result<i32, i32> { self.inner.ioctl_fionread(fd) }
        fn open_blkdiscard_fd(&mut self, p: &[u8], f: bool) -> Result<i32, i32> { self.inner.open_blkdiscard_fd(p, f) }
        fn blkdev_geometry(&self, fd: i32) -> Result<(u64, i32), (&'static [u8], i32)> { self.inner.blkdev_geometry(fd) }
        fn blkdev_discard_range(&mut self, fd: i32, a: u8, s: u64, l: u64) -> Result<(), i32> { self.inner.blkdev_discard_range(fd, a, s, l) }
        fn open_tunelp_fd(&mut self, p: &[u8]) -> Result<i32, i32> { self.inner.open_tunelp_fd(p) }
        fn ioctl_int_out(&self, fd: i32, r: u64, i: i32) -> Result<(i32, i32), i32> { self.inner.ioctl_int_out(fd, r, i) }
        fn ioctl_val(&mut self, fd: i32, r: u64, v: i64) -> Result<i32, i32> { self.inner.ioctl_val(fd, r, v) }
        fn faccessat_nofollow(&self, p: &[u8]) -> Result<(), i32> { self.inner.faccessat_nofollow(p) }
        fn acquire_pwd_lock(&mut self) -> Result<i32, i32> { self.inner.acquire_pwd_lock() }
        fn run_editor_wait(&mut self, e: &[u8], a: &[u8], f: &[u8]) -> Result<i32, i32> { self.inner.run_editor_wait(e, a, f) }
        fn run_pty_replay(&mut self, s: &[u8], c: Option<&[u8]>, e: bool, st: &[(u64, u32, Vec<u8>)]) -> Result<i32, (&'static [u8], i32)> { self.inner.run_pty_replay(s, c, e, st) }
        fn prctl_sched_core(&mut self, c: i32, p: i32, s: i32) -> Result<u64, i32> { self.inner.prctl_sched_core(c, p, s) }
        fn open_wr_only_existing(&mut self, p: &[u8]) -> Result<i32, i32> { self.inner.open_wr_only_existing(p) }
        fn open_tty_wr_nonblock(&mut self, p: &[u8]) -> Result<i32, i32> { self.inner.open_tty_wr_nonblock(p) }
        fn read_zcat_file(&mut self, p: &[u8]) -> Result<Vec<u8>, i32> { self.inner.read_zcat_file(p) }
        fn set_stdin_nonblock(&mut self, e: bool, r: Option<i32>) -> Result<i32, i32> { self.inner.set_stdin_nonblock(e, r) }
        fn blkpr_ioctl(&mut self, fd: i32, c: u8, k: u64, o: u64, p: u32, f: u32) -> Result<i32, i32> { self.inner.blkpr_ioctl(fd, c, k, o, p, f) }
        fn ldattach_run(&mut self, d: &[u8], l: i32, s: i32, b: u8, p: u8, st: u8, si: u32, ci: u32, i: Option<&[u8]>, ps: u32, gm: u32, db: bool, pn: &[u8]) -> Result<(), (u8, i32)> { self.inner.ldattach_run(d, l, s, b, p, st, si, ci, i, ps, gm, db, pn) }
        fn open_ro_flags(&mut self, p: &[u8], n: bool) -> Result<i32, i32> { self.inner.open_ro_flags(p, n) }
        fn blockdev_ioctl_typed(&mut self, fd: i32, i: u64, k: u8, iv: i64, np: bool) -> Result<u64, i32> { self.inner.blockdev_ioctl_typed(fd, i, k, iv, np) }
        fn blkdev_get_size_bytes(&self, fd: i32) -> Result<u64, i32> { self.inner.blkdev_get_size_bytes(fd) }
        fn open_flock_file(&mut self, p: &[u8], m: u8) -> Result<(i32, u8), i32> { self.inner.open_flock_file(p, m) }
        fn acquire_file_lock(&mut self, fd: i32, u: bool, o: i32, n: bool, s: i64, l: i64, t: Option<(i64, i64)>) -> Result<(), i32> { self.inner.acquire_file_lock(fd, u, o, n, s, l, t) }
        fn fork_exec_wait_flock(&mut self, cf: Option<i32>, c: &[u8], a: &[&[u8]], p: &[u8]) -> Result<i32, i32> { self.inner.fork_exec_wait_flock(cf, c, a, p) }
        fn page_size(&self) -> usize { self.inner.page_size() }
        fn open_fallocate_file(&mut self, p: &[u8], c: bool) -> Result<i32, i32> { self.inner.open_fallocate_file(p, c) }
        fn fallocate_fd(&mut self, fd: i32, m: i32, o: i64, l: i64, p: bool) -> Result<(), i32> { self.inner.fallocate_fd(fd, m, o, l, p) }
        fn lseek_whence(&self, fd: i32, o: i64, w: i32) -> Result<i64, i32> { self.inner.lseek_whence(fd, o, w) }
        fn cachestat_fd(&self, fd: i32) -> Result<[u64; 5], i32> { self.inner.cachestat_fd(fd) }
        fn mincore_resident_pages(&self, fd: i32, f: u64, p: usize) -> Result<u64, (u8, i32)> { self.inner.mincore_resident_pages(fd, f, p) }
        fn sched_get_prio_range(&self, p: i32) -> Result<(i32, i32), i32> { self.inner.sched_get_prio_range(p) }
        fn sched_getscheduler_pid(&self, p: i32) -> Result<(i32, i32), (u8, i32)> { self.inner.sched_getscheduler_pid(p) }
        fn sched_setscheduler_pid(&mut self, p: i32, po: i32, pr: i32) -> Result<(), i32> { self.inner.sched_setscheduler_pid(p, po, pr) }
        fn open_rfkill(&mut self, r: bool, n: bool) -> Result<i32, (u8, i32)> { self.inner.open_rfkill(r, n) }
        fn personality_syscall(&mut self, p: u64) -> Result<i32, i32> { self.inner.personality_syscall(p) }
        fn open_blkzone_dev(&mut self, p: &[u8], w: bool, e: bool) -> Result<i32, i32> { self.inner.open_blkzone_dev(p, w, e) }
        fn blkzone_report_ioctl(&self, fd: i32, s: u64, n: u32) -> Result<Vec<BlkZoneInfo>, i32> { self.inner.blkzone_report_ioctl(fd, s, n) }
        fn blkzone_range_ioctl(&mut self, fd: i32, o: u8, s: u64, n: u64) -> Result<(), i32> { self.inner.blkzone_range_ioctl(fd, o, s, n) }
        fn sysv_ipc_rmid(&mut self, k: u8, i: i32) -> Result<(), i32> { self.inner.sysv_ipc_rmid(k, i) }
        fn sysv_ipc_maxid(&self, k: u8) -> Result<i32, i32> { self.inner.sysv_ipc_maxid(k) }
        fn sysv_ipc_stat_id(&self, k: u8, i: i32) -> Result<(i32, i32), i32> { self.inner.sysv_ipc_stat_id(k, i) }
        fn posix_ipc_unlink(&mut self, k: u8, n: &[u8]) -> Result<(), i32> { self.inner.posix_ipc_unlink(k, n) }
        fn fitrim_ioctl(&mut self, fd: i32, s: u64, l: u64, m: u64) -> Result<u64, i32> { self.inner.fitrim_ioctl(fd, s, l, m) }
        fn prlimit64_call(&mut self, p: i32, r: i32, n: Option<(u64, u64)>) -> Result<(u64, u64), i32> { self.inner.prlimit64_call(p, r, n) }
        fn rtc_read_time(&self, fd: i32) -> Result<RtcDateTime, i32> { self.inner.rtc_read_time(fd) }
        fn rtc_wkalm_rd(&self, fd: i32) -> Result<RtcWkalm, i32> { self.inner.rtc_wkalm_rd(fd) }
        fn rtc_wkalm_set(&mut self, fd: i32, e: bool, dt: &RtcDateTime) -> Result<(), i32> { self.inner.rtc_wkalm_set(fd, e, dt) }
        fn rtc_alarm_set(&mut self, fd: i32, dt: &RtcDateTime, a: bool) -> Result<(), i32> { self.inner.rtc_alarm_set(fd, dt, a) }
        fn wdctl_read_info(&self, fd: i32) -> Result<WatchdogDevInfo, (&'static [u8], i32)> { self.inner.wdctl_read_info(fd) }
        fn wdctl_set_timeout(&mut self, fd: i32, t: i32) -> Result<i32, i32> { self.inner.wdctl_set_timeout(fd, t) }
        fn wdctl_set_pretimeout(&mut self, fd: i32, p: i32) -> Result<i32, i32> { self.inner.wdctl_set_pretimeout(fd, p) }
        fn wdctl_set_options(&mut self, fd: i32, f: i32) -> Result<(), i32> { self.inner.wdctl_set_options(fd, f) }
        fn wdctl_keepalive(&mut self, fd: i32) -> Result<(), i32> { self.inner.wdctl_keepalive(fd) }
        fn kill_sigqueue(&mut self, p: i32, s: i32, v: i32) -> Result<(), i32> { self.inner.kill_sigqueue(p, s, v) }
        fn pidfd_send_sig(&mut self, pf: i32, s: i32, v: Option<i32>) -> Result<(), i32> { self.inner.pidfd_send_sig(pf, s, v) }
        fn enosys_environ_addr(&self) -> u64 { self.inner.enosys_environ_addr() }
        fn enosys_exec(&mut self, b: &[u8], f: &[u8], a: &[&[u8]]) -> (u8, i32) { self.inner.enosys_exec(b, f, a) }
        fn sysv_ipc_ctl_buf(&self, k: u8, i: i32, c: i32) -> Result<(i32, [u8; 256]), i32> { self.inner.sysv_ipc_ctl_buf(k, i, c) }
        fn clock_gettime_id(&self, c: i32) -> Result<(i64, i64), i32> { self.inner.clock_gettime_id(c) }
        fn clock_getres_id(&self, c: i32) -> Result<(i64, i64), i32> { self.inner.clock_getres_id(c) }
        fn unix_stream_call_uuidd(&mut self, s: &[u8], r: &[u8], m: usize) -> Result<Vec<u8>, (&'static [u8], i32)> { self.inner.unix_stream_call_uuidd(s, r, m) }
        fn tioclinux_ioctl(&mut self, fd: i32, a: &mut [u8]) -> Result<i32, i32> { self.inner.tioclinux_ioctl(fd, a) }
        fn klogctl_call(&mut self, t: i32, l: i32) -> Result<i32, i32> { self.inner.klogctl_call(t, l) }
        fn unix_socket_connect(&mut self, s: &[u8], m: u8) -> Result<i32, i32> { self.inner.unix_socket_connect(s, m) }
        fn setns_fd(&mut self, fd: i32, n: i32) -> Result<(), i32> { self.inner.setns_fd(fd, n) }
        fn fchdir_fd(&mut self, fd: i32) -> Result<(), i32> { self.inner.fchdir_fd(fd) }
        fn fork_exec_wait_ns(&mut self, f: &[u8], a: &[&[u8]], e: Option<&[(&[u8], &[u8])]>) -> Result<i32, (u8, i32)> { self.inner.fork_exec_wait_ns(f, a, e) }
        fn prctl_op(&mut self, o: i32, a2: u64, a3: u64, a4: u64, a5: u64) -> Result<i32, i32> { self.inner.prctl_op(o, a2, a3, a4, a5) }
        fn prctl_get_pdeathsig(&self) -> Result<i32, i32> { self.inner.prctl_get_pdeathsig() }
        fn getresuid_ids(&self) -> Result<(u32, u32, u32), i32> { self.inner.getresuid_ids() }
        fn getresgid_ids(&self) -> Result<(u32, u32, u32), i32> { self.inner.getresgid_ids() }
        fn setresuid_ids(&mut self, r: u32, e: u32, s: u32) -> Result<(), i32> { self.inner.setresuid_ids(r, e, s) }
        fn setresgid_ids(&mut self, r: u32, e: u32, s: u32) -> Result<(), i32> { self.inner.setresgid_ids(r, e, s) }
        fn capget_v3(&self, p: i32) -> Result<[(u32, u32, u32); 2], i32> { self.inner.capget_v3(p) }
        fn capset_v3(&mut self, d: [(u32, u32, u32); 2]) -> Result<(), i32> { self.inner.capset_v3(d) }
        fn mount_fs(&mut self, s: Option<&[u8]>, t: &[u8], f: Option<&[u8]>, fl: u64, d: Option<&[u8]>) -> Result<(), i32> { self.inner.mount_fs(s, t, f, fl, d) }
        fn klogctl_read_buf(&mut self, t: i32, b: &mut [u8]) -> Result<usize, i32> { self.inner.klogctl_read_buf(t, b) }
        fn swapon_path(&mut self, p: &[u8], s: i32) -> Result<(), i32> { self.inner.swapon_path(p, s) }
        fn unshare_flags(&mut self, f: i32) -> Result<(), i32> { self.inner.unshare_flags(f) }
        fn run_pty_script(&mut self, s: &[u8], c: Option<&[u8]>, ea: Option<&[&[u8]]>, ec: bool, o: Option<i32>, m: Option<u64>, f: bool) -> Result<(i32, bool), (&'static [u8], i32)> {
            self.inner.run_pty_script(s, c, ea, ec, o, m, f)
        }
        fn xattr_list(&self, p: &[u8], f: bool) -> Result<Vec<Vec<u8>>, i32> { self.inner.xattr_list(p, f) }
        fn xattr_get(&self, p: &[u8], n: &[u8], f: bool) -> Result<Vec<u8>, i32> { self.inner.xattr_get(p, n, f) }
        fn xattr_set(&mut self, p: &[u8], n: &[u8], v: &[u8], fl: i32, f: bool) -> Result<(), i32> { self.inner.xattr_set(p, n, v, fl, f) }
        fn xattr_remove(&mut self, p: &[u8], n: &[u8], f: bool) -> Result<(), i32> { self.inner.xattr_remove(p, n, f) }
        fn netlink_dump_routes(&self, f: u8) -> Result<Vec<NetlinkRoute>, i32> { self.inner.netlink_dump_routes(f) }
        fn fork_exec_capture(&mut self, f: &[u8], a: &[&[u8]], e: &[(&[u8], &[u8])], cs: bool, ss: bool) -> Result<(i32, Vec<u8>), i32> {
            self.inner.fork_exec_capture(f, a, e, cs, ss)
        }
        fn fork_exec_stdio(
            &mut self,
            file: &[u8],
            argv: &[&[u8]],
            _env_exact: Option<&[(&[u8], &[u8])]>,
            stdin_data: Option<&[u8]>,
            _capture_stdout: bool,
            _capture_stderr: bool,
            _cwd: Option<&[u8]>,
        ) -> Result<(i32, Vec<u8>, Vec<u8>), i32> {
            if let Some(hook) = self.exec_hook {
                Ok(hook(file, argv, stdin_data))
            } else {
                Ok((0, Vec::new(), Vec::new()))
            }
        }
    }

    #[test]
    fn sccs_full_lifecycle_admin_get_delta_prs_what_val() {
        let mut sys = TestSys::default();
        sys.inner.files.insert(
            b"src.c".to_vec(),
            b"/* %W% %Y% */\nint main(void) {\n    return 0;\n}\n".to_vec(),
        );

        // 1. admin -i
        assert_eq!(
            run_admin(b"admin", &[b"-isrc.c", b"-ftC", b"-yinit", b"s.src.c"], &mut sys),
            0
        );
        assert!(sys.inner.files.contains_key(b"s.src.c".as_slice()));

        // val passes on newly created file
        assert_eq!(run_val(b"val", &[b"-r1.1", b"-yC", b"-msrc.c", b"s.src.c"], &mut sys), 0);

        // 2. get -e
        sys.inner.stdout.clear();
        assert_eq!(run_get(b"get", &[b"-e", b"s.src.c"], &mut sys), 0);
        assert_eq!(sys.inner.stdout, b"1.1\nnew delta 1.2\n4 lines\n");
        assert!(sys.inner.files.contains_key(b"p.src.c".as_slice()));
        assert_eq!(
            sys.inner.files.get(b"src.c".as_slice()).unwrap(),
            b"/* %W% %Y% */\nint main(void) {\n    return 0;\n}\n"
        );

        // sact lists active edit
        sys.inner.stdout.clear();
        assert_eq!(run_sact(b"sact", &[b"s.src.c"], &mut sys), 0);
        assert!(sys.inner.stdout.starts_with(b"1.1 1.2 alice "));

        // Modify g-file and run delta
        sys.inner.files.insert(
            b"src.c".to_vec(),
            b"/* %W% %Y% */\nint main(void) {\n    int x = 42;\n    return x;\n}\n".to_vec(),
        );
        sys.inner.now_sec += 60;
        sys.inner.stdout.clear();
        assert_eq!(run_delta(b"delta", &[b"-ysecond rev", b"s.src.c"], &mut sys), 0);
        assert_eq!(
            sys.inner.stdout,
            b"1.2\n2 inserted\n1 deleted\n3 unchanged\n"
        );
        assert!(!sys.inner.files.contains_key(b"p.src.c".as_slice()));
        assert!(!sys.inner.files.contains_key(b"src.c".as_slice()));

        // 3. get -p (default 1.2) expands keywords, and get -p -r1.1 reconstructs 1.1
        sys.inner.stdout.clear();
        sys.inner.stderr.clear();
        assert_eq!(run_get(b"get", &[b"-p", b"s.src.c"], &mut sys), 0);
        assert_eq!(
            sys.inner.stdout,
            b"/* @(#)src.c\t1.2 C */\nint main(void) {\n    int x = 42;\n    return x;\n}\n"
        );
        assert_eq!(sys.inner.stderr, b"1.2\n5 lines\n");

        sys.inner.stdout.clear();
        assert_eq!(run_get(b"get", &[b"-p", b"-s", b"-r1.1", b"s.src.c"], &mut sys), 0);
        assert_eq!(
            sys.inner.stdout,
            b"/* @(#)src.c\t1.1 C */\nint main(void) {\n    return 0;\n}\n"
        );

        // 4. prs reports delta table
        sys.inner.stdout.clear();
        assert_eq!(
            run_prs(b"prs", &[b"-d:I: :P: :C:", b"s.src.c"], &mut sys),
            0
        );
        let prs_out = core::str::from_utf8(&sys.inner.stdout).unwrap();
        assert!(prs_out.contains("1.2 alice second rev"));
        assert!(prs_out.contains("1.1 alice init"));

        // 5. what scans expanded g-file
        assert_eq!(run_get(b"get", &[b"-s", b"s.src.c"], &mut sys), 0);
        sys.inner.stdout.clear();
        assert_eq!(run_what(b"what", &[b"src.c"], &mut sys), 0);
        assert_eq!(sys.inner.stdout, b"src.c:\n\tsrc.c\t1.2 C */\n");
    }

    #[test]
    fn sccs_branch_rmdel_unget_and_val_corruption() {
        let mut sys = TestSys::default();
        sys.inner.files.insert(b"f.txt".to_vec(), b"one\ntwo\n".to_vec());
        assert_eq!(run_admin(b"admin", &[b"-if.txt", b"-fb", b"-yinit", b"s.f.txt"], &mut sys), 0);
        assert_eq!(run_get(b"get", &[b"-e", b"-s", b"s.f.txt"], &mut sys), 0);
        sys.inner.files.insert(b"f.txt".to_vec(), b"one\ntwo\nthree\n".to_vec());
        assert_eq!(run_delta(b"delta", &[b"-s", b"-yadd three", b"s.f.txt"], &mut sys), 0);

        // Edit 1.1 -> creates branch 1.1.1.1
        assert_eq!(run_get(b"get", &[b"-e", b"-s", b"-r1.1", b"s.f.txt"], &mut sys), 0);
        sys.inner.files.insert(b"f.txt".to_vec(), b"one\nbranch\n".to_vec());
        assert_eq!(run_delta(b"delta", &[b"-s", b"-ybranch1", b"s.f.txt"], &mut sys), 0);

        // Verify both 1.2 and 1.1.1.1 reconstruct cleanly
        sys.inner.stdout.clear();
        assert_eq!(run_get(b"get", &[b"-p", b"-s", b"-r1.2", b"s.f.txt"], &mut sys), 0);
        assert_eq!(sys.inner.stdout, b"one\ntwo\nthree\n");

        sys.inner.stdout.clear();
        assert_eq!(run_get(b"get", &[b"-p", b"-s", b"-r1.1.1.1", b"s.f.txt"], &mut sys), 0);
        assert_eq!(sys.inner.stdout, b"one\nbranch\n");

        // unget cancels an edit
        assert_eq!(run_get(b"get", &[b"-e", b"-s", b"s.f.txt"], &mut sys), 0);
        sys.inner.stdout.clear();
        assert_eq!(run_unget(b"unget", &[b"s.f.txt"], &mut sys), 0);
        assert_eq!(sys.inner.stdout, b"1.3\n");
        assert!(!sys.inner.files.contains_key(b"p.f.txt".as_slice()));

        // rmdel removes leaf 1.1.1.1
        assert_eq!(run_rmdel(b"rmdel", &[b"-r1.1.1.1", b"s.f.txt"], &mut sys), 0);
        assert_eq!(run_val(b"val", &[b"-s", b"-r1.1.1.1", b"s.f.txt"], &mut sys), VAL_SID_NONEXIST);

        // Corrupt s-file checksum -> val detects 0x20, admin -z fixes it
        let mut sbytes = sys.inner.files.get(b"s.f.txt".as_slice()).unwrap().clone();
        sbytes[2] = if sbytes[2] == b'0' { b'1' } else { b'0' };
        sys.inner.files.insert(b"s.f.txt".to_vec(), sbytes);
        assert_eq!(run_val(b"val", &[b"-s", b"s.f.txt"], &mut sys), VAL_CORRUPT);
        assert_eq!(run_admin(b"admin", &[b"-z", b"s.f.txt"], &mut sys), 0);
        assert_eq!(run_val(b"val", &[b"-s", b"s.f.txt"], &mut sys), 0);
    }

    #[test]
    fn sccs_frontend_create_edit_delget_info_clean() {
        let mut sys = TestSys::default();
        sys.inner.dirs.push(b"SCCS".to_vec());
        sys.inner.files.insert(b"app.c".to_vec(), b"line1\n".to_vec());

        assert_eq!(run_sccs(b"sccs", &[b"create", b"app.c"], &mut sys), 0);
        assert!(sys.inner.files.contains_key(b"SCCS/s.app.c".as_slice()));
        assert!(sys.inner.files.contains_key(b",app.c".as_slice()));

        assert_eq!(run_sccs(b"sccs", &[b"edit", b"app.c"], &mut sys), 0);
        sys.inner.stdout.clear();
        assert_eq!(run_sccs(b"sccs", &[b"tell"], &mut sys), 0);
        assert_eq!(sys.inner.stdout, b"app.c\n");
        assert_eq!(run_sccs(b"sccs", &[b"check"], &mut sys), 1);

        sys.inner.files.insert(b"app.c".to_vec(), b"line1\nline2\n".to_vec());
        assert_eq!(run_sccs(b"sccs", &[b"delget", b"-s", b"-yupdate", b"app.c"], &mut sys), 0);
        assert_eq!(run_sccs(b"sccs", &[b"check"], &mut sys), 0);
        assert!(sys.inner.files.contains_key(b"app.c".as_slice()));
        assert_eq!(run_sccs(b"sccs", &[b"clean"], &mut sys), 0);
        assert!(!sys.inner.files.contains_key(b"app.c".as_slice()));
    }

    #[test]
    fn uucp_uustat_uux_round_trip() {
        let mut sys = TestSys::default();
        sys.inner.env.push((b"RUSTBOX_UUCP_SPOOL".to_vec(), b"/spool".to_vec()));
        sys.inner.files.insert(b"/work/a.txt".to_vec(), b"hello uucp\n".to_vec());

        // uucp -r -j queues without copying
        assert_eq!(
            run_uucp(b"uucp", &[b"-r", b"-j", b"-C", b"/work/a.txt", b"/work/b.txt"], &mut sys),
            0
        );
        let jobid = trim_ascii_ws(&sys.inner.stdout).to_vec();
        assert!(!jobid.is_empty());
        assert!(!sys.inner.files.contains_key(b"/work/b.txt".as_slice()));

        // uustat lists the queued job
        sys.inner.stdout.clear();
        assert_eq!(run_uustat(b"uustat", &[], &mut sys), 0);
        assert!(sys.inner.stdout.starts_with(&jobid));

        // uustat -q shows 1C queued
        sys.inner.stdout.clear();
        assert_eq!(run_uustat(b"uustat", &[b"-q"], &mut sys), 0);
        assert!(sys.inner.stdout.windows(2).any(|w| w == b"1C"));

        // uustat -r rejuvenates, uustat -k kills
        assert_eq!(run_uustat(b"uustat", &[b"-r", &jobid], &mut sys), 0);
        assert_eq!(run_uustat(b"uustat", &[b"-k", &jobid], &mut sys), 0);
        sys.inner.stdout.clear();
        assert_eq!(run_uustat(b"uustat", &[], &mut sys), 0);
        assert!(sys.inner.stdout.is_empty());

        // uucp immediate local copy
        assert_eq!(
            run_uucp(b"uucp", &[b"/work/a.txt", b"/work/b.txt"], &mut sys),
            0
        );
        assert_eq!(sys.inner.files.get(b"/work/b.txt".as_slice()).unwrap(), b"hello uucp\n");

        // uux rejects forbidden redirection
        assert_ne!(run_uux(b"uux", &[b"!cat >> /tmp/out"], &mut sys), 0);

        // uux local execution with -p stdin & -j
        sys.inner.stdin = b"payload".to_vec();
        sys.inner.stdin_pos = 0;
        sys.exec_hook = Some(|_file, argv, stdin_data| {
            let mut out = b"CMD=".to_vec();
            out.extend_from_slice(argv[2]);
            out.extend_from_slice(b";IN=");
            out.extend_from_slice(stdin_data.unwrap_or(b""));
            out.push(b'\n');
            (0, out, Vec::new())
        });
        sys.inner.stdout.clear();
        assert_eq!(run_uux(b"uux", &[b"-p", b"-j", b"!cat >!(out.txt)"], &mut sys), 0);
        let uux_out = core::str::from_utf8(&sys.inner.stdout).unwrap();
        assert!(uux_out.contains("CMD=cat >out.txt;IN=payload\n"));

        // uucp -r with remote system queues for uustat -s / -u / -m
        sys.inner.stdout.clear();
        assert_eq!(
            run_uucp(b"uucp", &[b"-r", b"-j", b"/work/a.txt", b"remote1!/tmp/r.txt"], &mut sys),
            0
        );
        let rjob = trim_ascii_ws(&sys.inner.stdout).to_vec();
        assert!(rjob.starts_with(b"remote1"));

        sys.inner.stdout.clear();
        assert_eq!(run_uustat(b"uustat", &[b"-s", b"remote1"], &mut sys), 0);
        assert!(sys.inner.stdout.windows(7).any(|w| w == b"remote1"));

        sys.inner.stdout.clear();
        assert_eq!(run_uustat(b"uustat", &[b"-m"], &mut sys), 0);
        assert!(sys.inner.stdout.windows(7).any(|w| w == b"NO LINK"));
    }

    #[test]
    fn sccs_flags_locks_cutoff_include_exclude_and_val_stdin() {
        let mut sys = TestSys::default();
        // admin -n (no initial file) + flags + authorized user
        assert_eq!(
            run_admin(b"admin", &[b"-n", b"-fi", b"-ff1", b"-fc2", b"-aalice", b"s.empty.txt"], &mut sys),
            0
        );
        assert_eq!(run_admin(b"admin", &[b"-h", b"s.empty.txt"], &mut sys), 0);

        // Unauthorized user cannot get -e
        sys.inner.env.push((b"USER".to_vec(), b"bob".to_vec()));
        assert_ne!(run_get(b"get", &[b"-e", b"s.empty.txt"], &mut sys), 0);
        sys.inner.env.push((b"USER".to_vec(), b"alice".to_vec()));

        // Edit 1.1 -> 1.2 (insert 2 lines with keyword)
        assert_eq!(run_get(b"get", &[b"-e", b"-s", b"s.empty.txt"], &mut sys), 0);
        sys.inner.files.insert(b"empty.txt".to_vec(), b"%I% lineA\nlineB\n".to_vec());
        sys.inner.now_sec += 100;
        sys.inner.stdout.clear();
        assert_eq!(run_delta(b"delta", &[b"-p", b"-s", b"-yv2", b"s.empty.txt"], &mut sys), 0);
        assert!(sys.inner.stdout.windows(8).any(|w| w == b"> lineB\n"));

        // get -m -n -p shows module and SID prefixes
        sys.inner.stdout.clear();
        assert_eq!(run_get(b"get", &[b"-m", b"-n", b"-p", b"-s", b"s.empty.txt"], &mut sys), 0);
        assert_eq!(sys.inner.stdout, b"empty.txt\t1.2\t1.2 lineA\nempty.txt\t1.2\tlineB\n");

        // New release 2.1, then lock release 2 and verify get -e -r2 fails
        assert_eq!(run_get(b"get", &[b"-e", b"-s", b"-r2", b"s.empty.txt"], &mut sys), 0);
        sys.inner.files.insert(b"empty.txt".to_vec(), b"%I% lineA\nlineB\nlineC\n".to_vec());
        sys.inner.now_sec += 100;
        assert_eq!(run_delta(b"delta", &[b"-s", b"-yv3", b"s.empty.txt"], &mut sys), 0);

        // Exclude 2.1 while getting 2.1 -> reconstructs 1.2 content
        sys.inner.stdout.clear();
        assert_eq!(run_get(b"get", &[b"-p", b"-s", b"-r2.1", b"-x2.1", b"s.empty.txt"], &mut sys), 0);
        assert_eq!(sys.inner.stdout, b"2.1 lineA\nlineB\n");

        // Lock release 2 -> get -e fails; unlock -> succeeds
        assert_eq!(run_admin(b"admin", &[b"-fl2", b"s.empty.txt"], &mut sys), 0);
        assert_ne!(run_get(b"get", &[b"-e", b"-s", b"s.empty.txt"], &mut sys), 0);
        assert_eq!(run_admin(b"admin", &[b"-dl2", b"s.empty.txt"], &mut sys), 0);
        assert_eq!(run_get(b"get", &[b"-e", b"-s", b"s.empty.txt"], &mut sys), 0);
        assert_eq!(run_unget(b"unget", &[b"-s", b"s.empty.txt"], &mut sys), 0);

        // val - stdin batch checking
        sys.inner.stdin = b"-r1.2 s.empty.txt\n-r9.9 s.empty.txt\n-r1 s.empty.txt\n".to_vec();
        sys.inner.stdin_pos = 0;
        sys.inner.stdout.clear();
        assert_eq!(run_val(b"val", &[b"-"], &mut sys), VAL_SID_NONEXIST | VAL_SID_INVALID);
    }
}
