// SPDX-License-Identifier: GPL-3.0-or-later

extern crate alloc;

use alloc::vec::Vec;

use crate::digest::{md5, sha256, sha512};

const CRYPT_B64: &[u8; 64] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
const ROUNDS_DEFAULT: u32 = 5000;
const ROUNDS_MIN: u32 = 1000;
const ROUNDS_MAX: u32 = 999_999_999;

fn b64_from_24bit(b2: u8, b1: u8, b0: u8, n: usize, out: &mut Vec<u8>) {
    let mut w = ((b2 as u32) << 16) | ((b1 as u32) << 8) | (b0 as u32);
    for _ in 0..n {
        out.push(CRYPT_B64[(w & 0x3f) as usize]);
        w >>= 6;
    }
}

fn sanitize_salt(salt: &[u8], max_len: usize) -> &[u8] {
    let end = salt
        .iter()
        .position(|&b| b == b'$' || b == 0)
        .unwrap_or(salt.len())
        .min(max_len);
    &salt[..end]
}

fn append_u32_decimal(out: &mut Vec<u8>, mut v: u32) {
    if v == 0 {
        out.push(b'0');
        return;
    }
    let mut buf = [0u8; 10];
    let mut idx = 0usize;
    while v > 0 {
        buf[idx] = b'0' + ((v % 10) as u8);
        v /= 10;
        idx += 1;
    }
    while idx > 0 {
        idx -= 1;
        out.push(buf[idx]);
    }
}

fn parse_rounds_prefix(rest: &[u8]) -> Result<(Option<u32>, &[u8]), ()> {
    if !rest.starts_with(b"rounds=") {
        return Ok((None, rest));
    }
    let after = &rest[7..];
    let dollar = after.iter().position(|&b| b == b'$').ok_or(())?;
    let digits = &after[..dollar];
    if digits.is_empty() || !digits.iter().all(|b| b.is_ascii_digit()) {
        return Err(());
    }
    let mut val = 0u64;
    for &b in digits {
        val = val.saturating_mul(10).saturating_add((b - b'0') as u64);
        if val > ROUNDS_MAX as u64 {
            val = ROUNDS_MAX as u64;
        }
    }
    let clamped = (val as u32).clamp(ROUNDS_MIN, ROUNDS_MAX);
    Ok((Some(clamped), &after[dollar + 1..]))
}

/// Compute POSIX/glibc `$1$` (MD5-crypt) hash string.
pub fn crypt_md5(key: &[u8], salt: &[u8]) -> Result<Vec<u8>, ()> {
    let salt = sanitize_salt(salt, 8);
    let key_len = key.len();

    let mut buf = Vec::with_capacity(key_len * 2 + salt.len() + 16);
    buf.extend_from_slice(key);
    buf.extend_from_slice(salt);
    buf.extend_from_slice(key);
    let alt_result = md5(&buf);

    buf.clear();
    buf.extend_from_slice(key);
    buf.extend_from_slice(b"$1$");
    buf.extend_from_slice(salt);

    let mut cnt = key_len;
    while cnt > 16 {
        buf.extend_from_slice(&alt_result);
        cnt -= 16;
    }
    if cnt > 0 {
        buf.extend_from_slice(&alt_result[..cnt]);
    }

    let mut c = key_len;
    while c > 0 {
        if (c & 1) != 0 {
            buf.push(0);
        } else {
            buf.push(key[0]);
        }
        c >>= 1;
    }
    let mut a = md5(&buf);

    for i in 0..1000usize {
        buf.clear();
        if (i & 1) != 0 {
            buf.extend_from_slice(key);
        } else {
            buf.extend_from_slice(&a);
        }
        if (i % 3) != 0 {
            buf.extend_from_slice(salt);
        }
        if (i % 7) != 0 {
            buf.extend_from_slice(key);
        }
        if (i & 1) != 0 {
            buf.extend_from_slice(&a);
        } else {
            buf.extend_from_slice(key);
        }
        a = md5(&buf);
    }

    let mut out = Vec::with_capacity(3 + salt.len() + 1 + 22);
    out.extend_from_slice(b"$1$");
    out.extend_from_slice(salt);
    out.push(b'$');
    b64_from_24bit(a[0], a[6], a[12], 4, &mut out);
    b64_from_24bit(a[1], a[7], a[13], 4, &mut out);
    b64_from_24bit(a[2], a[8], a[14], 4, &mut out);
    b64_from_24bit(a[3], a[9], a[15], 4, &mut out);
    b64_from_24bit(a[4], a[10], a[5], 4, &mut out);
    b64_from_24bit(0, 0, a[11], 2, &mut out);
    Ok(out)
}

fn crypt_sha_core<const N: usize>(
    key: &[u8],
    salt: &[u8],
    rounds: Option<u32>,
    prefix: &[u8],
    hash_fn: fn(&[u8]) -> [u8; N],
) -> Vec<u8> {
    let salt = sanitize_salt(salt, 16);
    let key_len = key.len();
    let salt_len = salt.len();
    let effective_rounds = rounds.unwrap_or(ROUNDS_DEFAULT).clamp(ROUNDS_MIN, ROUNDS_MAX);

    let mut buf = Vec::with_capacity(key_len * 2 + salt_len + N * 2);
    buf.extend_from_slice(key);
    buf.extend_from_slice(salt);
    buf.extend_from_slice(key);
    let b = hash_fn(&buf);

    buf.clear();
    buf.extend_from_slice(key);
    buf.extend_from_slice(salt);
    let mut cnt = key_len;
    while cnt > N {
        buf.extend_from_slice(&b);
        cnt -= N;
    }
    if cnt > 0 {
        buf.extend_from_slice(&b[..cnt]);
    }
    let mut c = key_len;
    while c > 0 {
        if (c & 1) != 0 {
            buf.extend_from_slice(&b);
        } else {
            buf.extend_from_slice(key);
        }
        c >>= 1;
    }
    let mut a = hash_fn(&buf);

    // P sequence
    buf.clear();
    for _ in 0..key_len {
        buf.extend_from_slice(key);
    }
    let dp = hash_fn(&buf);
    let mut p_bytes = Vec::with_capacity(key_len);
    let mut rem = key_len;
    while rem >= N {
        p_bytes.extend_from_slice(&dp);
        rem -= N;
    }
    if rem > 0 {
        p_bytes.extend_from_slice(&dp[..rem]);
    }

    // S sequence
    buf.clear();
    let s_reps = 16usize + (a[0] as usize);
    for _ in 0..s_reps {
        buf.extend_from_slice(salt);
    }
    let ds = hash_fn(&buf);
    let mut s_bytes = Vec::with_capacity(salt_len);
    rem = salt_len;
    while rem >= N {
        s_bytes.extend_from_slice(&ds);
        rem -= N;
    }
    if rem > 0 {
        s_bytes.extend_from_slice(&ds[..rem]);
    }

    for r in 0..effective_rounds {
        buf.clear();
        if (r & 1) != 0 {
            buf.extend_from_slice(&p_bytes);
        } else {
            buf.extend_from_slice(&a);
        }
        if (r % 3) != 0 {
            buf.extend_from_slice(&s_bytes);
        }
        if (r % 7) != 0 {
            buf.extend_from_slice(&p_bytes);
        }
        if (r & 1) != 0 {
            buf.extend_from_slice(&a);
        } else {
            buf.extend_from_slice(&p_bytes);
        }
        a = hash_fn(&buf);
    }

    let mut out = Vec::with_capacity(64 + N * 2);
    out.extend_from_slice(prefix);
    if rounds.is_some() {
        out.extend_from_slice(b"rounds=");
        append_u32_decimal(&mut out, effective_rounds);
        out.push(b'$');
    }
    out.extend_from_slice(salt);
    out.push(b'$');

    if N == 32 {
        b64_from_24bit(a[0], a[10], a[20], 4, &mut out);
        b64_from_24bit(a[21], a[1], a[11], 4, &mut out);
        b64_from_24bit(a[12], a[22], a[2], 4, &mut out);
        b64_from_24bit(a[3], a[13], a[23], 4, &mut out);
        b64_from_24bit(a[24], a[4], a[14], 4, &mut out);
        b64_from_24bit(a[15], a[25], a[5], 4, &mut out);
        b64_from_24bit(a[6], a[16], a[26], 4, &mut out);
        b64_from_24bit(a[27], a[7], a[17], 4, &mut out);
        b64_from_24bit(a[18], a[28], a[8], 4, &mut out);
        b64_from_24bit(a[9], a[19], a[29], 4, &mut out);
        b64_from_24bit(0, a[31], a[30], 3, &mut out);
    } else {
        b64_from_24bit(a[0], a[21], a[42], 4, &mut out);
        b64_from_24bit(a[22], a[43], a[1], 4, &mut out);
        b64_from_24bit(a[44], a[2], a[23], 4, &mut out);
        b64_from_24bit(a[3], a[24], a[45], 4, &mut out);
        b64_from_24bit(a[25], a[46], a[4], 4, &mut out);
        b64_from_24bit(a[47], a[5], a[26], 4, &mut out);
        b64_from_24bit(a[6], a[27], a[48], 4, &mut out);
        b64_from_24bit(a[28], a[49], a[7], 4, &mut out);
        b64_from_24bit(a[50], a[8], a[29], 4, &mut out);
        b64_from_24bit(a[9], a[30], a[51], 4, &mut out);
        b64_from_24bit(a[31], a[52], a[10], 4, &mut out);
        b64_from_24bit(a[53], a[11], a[32], 4, &mut out);
        b64_from_24bit(a[12], a[33], a[54], 4, &mut out);
        b64_from_24bit(a[34], a[55], a[13], 4, &mut out);
        b64_from_24bit(a[56], a[14], a[35], 4, &mut out);
        b64_from_24bit(a[15], a[36], a[57], 4, &mut out);
        b64_from_24bit(a[37], a[58], a[16], 4, &mut out);
        b64_from_24bit(a[59], a[17], a[38], 4, &mut out);
        b64_from_24bit(a[18], a[39], a[60], 4, &mut out);
        b64_from_24bit(a[40], a[61], a[19], 4, &mut out);
        b64_from_24bit(a[62], a[20], a[41], 4, &mut out);
        b64_from_24bit(0, 0, a[63], 2, &mut out);
    }

    out
}

/// Compute Ulrich Drepper's `$5$` (SHA-256-crypt) hash string.
pub fn crypt_sha256(key: &[u8], salt: &[u8], rounds: Option<u32>) -> Result<Vec<u8>, ()> {
    Ok(crypt_sha_core(key, salt, rounds, b"$5$", sha256))
}

/// Compute Ulrich Drepper's `$6$` (SHA-512-crypt) hash string.
pub fn crypt_sha512(key: &[u8], salt: &[u8], rounds: Option<u32>) -> Result<Vec<u8>, ()> {
    Ok(crypt_sha_core(key, salt, rounds, b"$6$", sha512))
}

/// Parse a crypt setting (`$1$...`, `$5$...`, `$6$...`) and compute the hash.
pub fn crypt_hash(key: &[u8], setting: &[u8]) -> Result<Vec<u8>, ()> {
    if let Some(rest) = setting.strip_prefix(b"$1$") {
        let salt = sanitize_salt(rest, 8);
        return crypt_md5(key, salt);
    }
    if let Some(rest) = setting.strip_prefix(b"$5$") {
        let (rounds, salt_part) = parse_rounds_prefix(rest)?;
        let salt = sanitize_salt(salt_part, 16);
        return crypt_sha256(key, salt, rounds);
    }
    if let Some(rest) = setting.strip_prefix(b"$6$") {
        let (rounds, salt_part) = parse_rounds_prefix(rest)?;
        let salt = sanitize_salt(salt_part, 16);
        return crypt_sha512(key, salt, rounds);
    }
    Err(())
}

/// Constant-time password verification against a stored crypt hash.
pub fn verify_crypt(key: &[u8], stored_hash: &[u8]) -> bool {
    let Ok(computed) = crypt_hash(key, stored_hash) else {
        return false;
    };
    if computed.len() != stored_hash.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..computed.len() {
        diff |= computed[i] ^ stored_hash[i];
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drepper_sha256_crypt_vectors() {
        let h1 = crypt_hash(b"Hello world!", b"$5$saltstring").unwrap();
        assert_eq!(
            h1,
            b"$5$saltstring$5B8vYYiY.CVt1RlTTf8KbXBH3hsxY/GNooZaBBGWEc5"
        );
        assert!(verify_crypt(b"Hello world!", &h1));
        assert!(!verify_crypt(b"Hello world?", &h1));

        let h2 = crypt_hash(b"Hello world!", b"$5$rounds=10000$saltstringsaltstring").unwrap();
        assert_eq!(
            h2,
            b"$5$rounds=10000$saltstringsaltst$3xv.VbSHBb41AL9AvLeujZkZRBAwqFMz2.opqey6IcA"
        );
        assert!(verify_crypt(b"Hello world!", &h2));

        let h3 = crypt_sha256(b"This is just a test", b"toolongsaltstring", Some(5000)).unwrap();
        assert_eq!(
            h3,
            b"$5$rounds=5000$toolongsaltstrin$Un/5jzAHMgOGZ5.mWJpuVolil07guHPvOW8mGRcvxa5"
        );
    }

    #[test]
    fn drepper_sha512_crypt_vectors() {
        let h1 = crypt_hash(b"Hello world!", b"$6$saltstring").unwrap();
        assert_eq!(
            h1,
            b"$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1"
        );
        assert!(verify_crypt(b"Hello world!", &h1));
        assert!(!verify_crypt(b"wrong", &h1));

        let h2 = crypt_hash(b"Hello world!", b"$6$rounds=10000$saltstringsaltstring").unwrap();
        assert_eq!(
            h2,
            b"$6$rounds=10000$saltstringsaltst$OW1/O6BYHV6BcXZu8QVeXbDWra3Oeqh0sbHbbMCVNSnCM/UrjmM0Dp8vOuZeHBy/YTBmSK6H9qs/y3RnOaw5v."
        );
    }

    #[test]
    fn md5_crypt_vector_and_edge_cases() {
        let h = crypt_hash(b"Hello world!", b"$1$saltstri").unwrap();
        assert_eq!(h, b"$1$saltstri$YMyguxXMBpd2TEZ.vS/3q1");
        assert!(verify_crypt(b"Hello world!", &h));
        assert!(!verify_crypt(b"Hello world", &h));

        // Salt truncation to 8 bytes for $1$
        let h_trunc = crypt_hash(b"Hello world!", b"$1$saltstringsaltstring").unwrap();
        assert_eq!(h_trunc, h);

        // Rounds clamping
        let h_min = crypt_sha256(b"pw", b"salt", Some(50)).unwrap();
        assert!(h_min.starts_with(b"$5$rounds=1000$salt$"));

        // Invalid settings
        assert!(crypt_hash(b"pw", b"$2b$10$abcdef").is_err());
        assert!(crypt_hash(b"pw", b"$5$rounds=abc$salt").is_err());
        assert!(!verify_crypt(b"pw", b"$5$saltstring"));
    }
}
