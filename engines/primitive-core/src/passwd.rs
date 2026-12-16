// SPDX-License-Identifier: GPL-3.0-or-later

extern crate alloc;

use alloc::vec::Vec;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PasswdRecord<'a> {
    pub name: &'a [u8],
    pub uid: u32,
    pub gid: u32,
    pub gecos: &'a [u8],
    pub dir: &'a [u8],
    pub shell: &'a [u8],
}

/// Unsigned decimal field, including the full u32 range.
pub fn parse_u32_ascii(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() {
        return None;
    }
    let mut val: u32 = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
    }
    Some(val)
}

/// Numeric user or group operand. The all-ones ID is reserved.
pub fn parse_id(bytes: &[u8]) -> Option<u32> {
    let id = parse_u32_ascii(bytes)?;
    (id != u32::MAX).then_some(id)
}

/// Parse `/proc/self/loginuid`; returns `None` when unset (`4294967295`) or malformed.
pub fn parse_loginuid(bytes: &[u8]) -> Option<u32> {
    let mut trimmed = bytes;
    while let Some(&last) = trimmed.last() {
        if last == b'\n' || last == b'\r' || last == b' ' || last == b'\t' {
            trimmed = &trimmed[..trimmed.len() - 1];
        } else {
            break;
        }
    }
    parse_id(trimmed)
}

fn parse_passwd_record(line: &[u8]) -> Option<PasswdRecord<'_>> {
    // Format: name:password:uid:gid:gecos:dir:shell
    let mut fields = line.split(|&b| b == b':');
    let name = fields.next()?;
    let _passwd = fields.next()?;
    let uid = parse_u32_ascii(fields.next()?)?;
    let gid = parse_u32_ascii(fields.next()?)?;
    let gecos = fields.next().unwrap_or(b"");
    let dir = fields.next().unwrap_or(b"");
    let shell = fields.next().unwrap_or(b"");
    Some(PasswdRecord {
        name,
        uid,
        gid,
        gecos,
        dir,
        shell,
    })
}

enum Key<'a> {
    Name(&'a [u8]),
    Id(u32),
}

fn passwd_entry<'a>(bytes: &'a [u8], key: Key<'_>) -> Option<PasswdRecord<'a>> {
    for line in bytes.split(|&b| b == b'\n') {
        if !line.is_empty() && line[0] != b'#' {
            if let Some(rec) = parse_passwd_record(line) {
                if match key {
                    Key::Name(n) => rec.name == n,
                    Key::Id(i) => rec.uid == i,
                } {
                    return Some(rec);
                }
            }
        }
    }
    None
}

/// Look up `uid` in `/etc/passwd` bytes and return the full record.
pub fn lookup_passwd_by_uid(passwd: &[u8], uid: u32) -> Option<PasswdRecord<'_>> {
    passwd_entry(passwd, Key::Id(uid))
}

/// Look up `username` in `/etc/passwd` bytes and return the full record.
pub fn lookup_passwd_by_name<'a>(passwd: &'a [u8], username: &[u8]) -> Option<PasswdRecord<'a>> {
    passwd_entry(passwd, Key::Name(username))
}

/// Look up `uid` in `/etc/passwd` bytes and return the corresponding username slice.
pub fn lookup_uid_in_passwd(passwd: &[u8], uid: u32) -> Option<&[u8]> {
    lookup_passwd_by_uid(passwd, uid).map(|rec| rec.name)
}

fn parse_group_head(line: &[u8]) -> Option<(&[u8], u32, &[u8])> {
    // Format: name:password:gid:member1,member2,...
    let mut fields = line.splitn(4, |&b| b == b':');
    let name = fields.next()?;
    fields.next()?;
    let gid = parse_u32_ascii(fields.next()?)?;
    Some((name, gid, fields.next().unwrap_or_default()))
}

fn group<'a>(bytes: &'a [u8], key: Key<'_>) -> Option<(&'a [u8], u32)> {
    for line in bytes.split(|&b| b == b'\n') {
        if !line.is_empty() && line[0] != b'#' {
            if let Some((name, gid, _)) = parse_group_head(line) {
                if match key {
                    Key::Name(n) => name == n,
                    Key::Id(i) => gid == i,
                } {
                    return Some((name, gid));
                }
            }
        }
    }
    None
}

/// Look up `gid` in `/etc/group` bytes and return the corresponding group name slice.
pub fn lookup_group_by_gid(group_bytes: &[u8], gid: u32) -> Option<&[u8]> {
    group(group_bytes, Key::Id(gid)).map(|r| r.0)
}

/// Look up `groupname` in `/etc/group` bytes and return the corresponding GID.
pub fn lookup_group_by_name(group_bytes: &[u8], groupname: &[u8]) -> Option<u32> {
    group(group_bytes, Key::Name(groupname)).map(|r| r.1)
}

/// Collect supplemental group GIDs from `/etc/group` for `username` (including `primary_gid` first).
pub fn user_groups_from_etc_group(
    group_bytes: &[u8],
    username: &[u8],
    primary_gid: u32,
) -> Vec<u32> {
    let mut gids = alloc::vec![primary_gid];
    for line in group_bytes.split(|&b| b == b'\n') {
        if line.is_empty() || line[0] == b'#' {
            continue;
        }
        if let Some((_, rec_gid, members_slice)) = parse_group_head(line) {
            if rec_gid != primary_gid
                && !members_slice.is_empty()
                && members_slice.split(|&b| b == b',').any(|m| m == username)
                && !gids.contains(&rec_gid)
            {
                gids.push(rec_gid);
            }
        }
    }
    gids
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_passwd_and_loginuid() {
        let passwd = b"root:x:0:0:root:/root:/bin/bash\nnobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n";
        assert_eq!(lookup_uid_in_passwd(passwd, 0), Some(&b"root"[..]));
        assert_eq!(lookup_uid_in_passwd(passwd, 65534), Some(&b"nobody"[..]));
        assert_eq!(lookup_uid_in_passwd(passwd, 1000), None);
        assert_eq!(parse_loginuid(b"4294967295\n"), None);
        assert_eq!(parse_loginuid(b"1000\n"), Some(1000));
    }
}
