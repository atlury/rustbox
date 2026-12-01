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
    if salt_or_rounds.starts_with(b"rounds=") && matches!(id, b'5' | b'6') {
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
