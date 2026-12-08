// SPDX-License-Identifier: GPL-3.0-or-later

pub fn unix_sec_to_epoch_days(sec: u64) -> u64 {
    sec / 86_400
}

pub fn subid_next_start(cur_max: u64, min_base: u64) -> u64 {
    if cur_max > min_base { cur_max } else { min_base }
}

pub fn pmap_exit_code(found_any: bool, all_found: bool) -> u8 {
    if !found_any {
        42
    } else if !all_found {
        1
    } else {
        0
    }
}

pub fn crypt_hash_body_valid_len(id: u8, len: u16) -> bool {
    match id {
        b'1' => len == 22,
        b'5' => len == 43,
        b'6' => len == 86,
        _ => false,
    }
}

fn is_crypt_b64_byte(b: u8) -> bool {
    b == b'.' || b == b'/' || b.is_ascii_alphanumeric()
}

pub fn validate_crypt_password_hash(hash: &[u8]) -> bool {
    if hash.is_empty() || hash == b"!" || hash == b"*" {
        return true;
    }
    if hash.len() == 13 && hash.iter().all(|&b| is_crypt_b64_byte(b)) {
        return true;
    }
    if !hash.starts_with(b"$") {
        return false;
    }
    // Format: $<id>[$rounds=<N>]$<salt>$<digest> or $<id>$<salt>$<digest>
    let mut parts = hash[1..].split(|&b| b == b'$');
    let Some(id_bytes) = parts.next() else {
        return false;
    };
    if id_bytes.len() != 1 {
        return false;
    }
    let id = id_bytes[0];
    let Some(mut salt_or_rounds) = parts.next() else {
        return false;
    };
    if let Some(rounds_val) = salt_or_rounds
        .strip_prefix(b"rounds=")
        .filter(|_| matches!(id, b'5' | b'6'))
    {
        if rounds_val.is_empty()
            || rounds_val.len() > 9
            || !rounds_val.iter().all(|b| b.is_ascii_digit())
            || (rounds_val.len() > 1 && rounds_val[0] == b'0')
        {
            return false;
        }
        let Ok(rounds_str) = core::str::from_utf8(rounds_val) else {
            return false;
        };
        let Ok(rounds_num) = rounds_str.parse::<u32>() else {
            return false;
        };
        if !(1000..=999_999_999).contains(&rounds_num) {
            return false;
        }
        let Some(next) = parts.next() else {
            return false;
        };
        salt_or_rounds = next;
    }
    let max_salt = if id == b'1' { 8 } else { 16 };
    if salt_or_rounds.is_empty()
        || salt_or_rounds.len() > max_salt
        || !salt_or_rounds.iter().all(|&b| is_crypt_b64_byte(b))
    {
        return false;
    }
    let Some(digest) = parts.next() else {
        return false;
    };
    if parts.next().is_some() {
        return false;
    }
    if digest.len() > u16::MAX as usize || !digest.iter().all(|&b| is_crypt_b64_byte(b)) {
        return false;
    }
    crypt_hash_body_valid_len(id, digest.len() as u16)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;

    #[test]
    fn validate_crypt_hash_rejects_rounds_injection() {
        let valid_sha512 = format!("$6$rounds=5000$saltsalt${}", "a".repeat(86));
        assert!(validate_crypt_password_hash(valid_sha512.as_bytes()));

        let bad_colon = format!("$6$rounds=5000:0:99999$saltsalt${}", "a".repeat(86));
        assert!(!validate_crypt_password_hash(bad_colon.as_bytes()));

        let bad_nl = format!("$6$rounds=5000\nroot::0:0$saltsalt${}", "a".repeat(86));
        assert!(!validate_crypt_password_hash(bad_nl.as_bytes()));

        let bad_low = format!("$6$rounds=10$saltsalt${}", "a".repeat(86));
        assert!(!validate_crypt_password_hash(bad_low.as_bytes()));

        let bad_empty = format!("$6$rounds=$saltsalt${}", "a".repeat(86));
        assert!(!validate_crypt_password_hash(bad_empty.as_bytes()));
    }
}
