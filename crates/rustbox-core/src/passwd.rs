// SPDX-License-Identifier: GPL-3.0-or-later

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
    if trimmed.is_empty() {
        return None;
    }
    let mut val: u32 = 0;
    let mut i = 0;
    while i < trimmed.len() {
        let b = trimmed[i];
        if !b.is_ascii_digit() {
            return None;
        }
        val = val.checked_mul(10)?.checked_add((b - b'0') as u32)?;
        i += 1;
    }
    if val == u32::MAX {
        None
    } else {
        Some(val)
    }
}

/// Look up `uid` in `/etc/passwd` bytes and return the corresponding username slice.
pub fn lookup_uid_in_passwd(passwd: &[u8], uid: u32) -> Option<&[u8]> {
    let mut start = 0;
    while start < passwd.len() {
        let mut end = start;
        while end < passwd.len() && passwd[end] != b'\n' {
            end += 1;
        }
        let line = &passwd[start..end];
        if !line.is_empty() && line[0] != b'#' {
            if let Some((name, line_uid)) = parse_passwd_line(line) {
                if line_uid == uid {
                    return Some(name);
                }
            }
        }
        start = end + 1;
    }
    None
}

fn parse_passwd_line(line: &[u8]) -> Option<(&[u8], u32)> {
    // Format: name:password:uid:gid:...
    let c1 = line.iter().position(|&b| b == b':')?;
    let name = &line[..c1];
    let rest1 = &line[c1 + 1..];
    let c2 = rest1.iter().position(|&b| b == b':')?;
    let rest2 = &rest1[c2 + 1..];
    let c3 = rest2.iter().position(|&b| b == b':')?;
    let uid_bytes = &rest2[..c3];
    if uid_bytes.is_empty() {
        return None;
    }
    let mut uid: u32 = 0;
    let mut i = 0;
    while i < uid_bytes.len() {
        let b = uid_bytes[i];
        if !b.is_ascii_digit() {
            return None;
        }
        uid = uid.checked_mul(10)?.checked_add((b - b'0') as u32)?;
        i += 1;
    }
    Some((name, uid))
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
