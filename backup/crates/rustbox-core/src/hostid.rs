// SPDX-License-Identifier: GPL-3.0-or-later

/// Parse glibc `/etc/hostid` (first 4 bytes little-endian).
pub fn hostid_from_file(bytes: &[u8]) -> Option<u32> {
    if bytes.len() < 4 {
        return None;
    }
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn parse_ipv4(tok: &[u8]) -> Option<[u8; 4]> {
    let mut octets = [0u8; 4];
    let mut part = 0usize;
    let mut i = 0usize;
    while part < 4 {
        if i >= tok.len() {
            return None;
        }
        let mut val: u16 = 0;
        let mut digits = 0usize;
        while i < tok.len() && tok[i] != b'.' {
            let b = tok[i];
            if !b.is_ascii_digit() {
                return None;
            }
            val = val * 10 + ((b - b'0') as u16);
            if val > 255 {
                return None;
            }
            digits += 1;
            i += 1;
        }
        if digits == 0 {
            return None;
        }
        octets[part] = val as u8;
        part += 1;
        if part < 4 {
            if i >= tok.len() || tok[i] != b'.' {
                return None;
            }
            i += 1;
        } else if i != tok.len() {
            return None;
        }
    }
    Some(octets)
}

/// Compute glibc `gethostid()` fallback from `/etc/hosts` + `/proc/sys/kernel/hostname`:
/// matches the first IPv4 entry whose hostname/alias equals `hostname`, and encodes it as
/// `u32::from_le_bytes([a, b, c, d]).rotate_left(16)` (matching glibc's `(h << 16 | h >> 16)`
/// on `in_addr.s_addr`).
pub fn hostid_from_hosts(hosts_bytes: &[u8], hostname_raw: &[u8]) -> Option<u32> {
    let mut hostname = hostname_raw;
    while let Some(&last) = hostname.last() {
        if last == b'\n' || last == b'\r' {
            hostname = &hostname[..hostname.len() - 1];
        } else {
            break;
        }
    }
    if hostname.is_empty() {
        return None;
    }

    let mut pos = 0;
    while pos < hosts_bytes.len() {
        let mut end = pos;
        while end < hosts_bytes.len() && hosts_bytes[end] != b'\n' {
            end += 1;
        }
        let mut line = &hosts_bytes[pos..end];
        if let Some(hash) = line.iter().position(|&b| b == b'#') {
            line = &line[..hash];
        }
        // Tokenize by ASCII whitespace
        let mut li = 0;
        while li < line.len() && line[li].is_ascii_whitespace() {
            li += 1;
        }
        let addr_start = li;
        while li < line.len() && !line[li].is_ascii_whitespace() {
            li += 1;
        }
        let addr_tok = &line[addr_start..li];
        if let Some(octets) = parse_ipv4(addr_tok) {
            while li < line.len() {
                while li < line.len() && line[li].is_ascii_whitespace() {
                    li += 1;
                }
                let h_start = li;
                while li < line.len() && !line[li].is_ascii_whitespace() {
                    li += 1;
                }
                if li > h_start && &line[h_start..li] == hostname {
                    return Some(u32::from_le_bytes(octets).rotate_left(16));
                }
            }
        }
        pos = end + 1;
    }
    None
}

pub fn format_hostid(id: u32) -> [u8; 9] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = [b'\n'; 9];
    let mut i = 0;
    while i < 8 {
        let shift = (7 - i) * 4;
        out[i] = HEX[((id >> shift) & 0xf) as usize];
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hostid_matches_container_oracle() {
        // Container /etc/hosts had: 172.17.0.3 271b0bdbc058 -> 11ac0300
        let hosts = b"127.0.0.1\tlocalhost\n172.17.0.3\t271b0bdbc058\n";
        let id = hostid_from_hosts(hosts, b"271b0bdbc058\n").unwrap();
        assert_eq!(id, 0x11ac_0300);
        assert_eq!(&format_hostid(id), b"11ac0300\n");
    }
}
