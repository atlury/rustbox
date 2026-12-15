//! SWAR 64-bit byte scans and Crochemore-Perrin Two-Way O(N) O(1)-space substring search.

const LO: u64 = 0x0101_0101_0101_0101;
const HI: u64 = 0x8080_8080_8080_8080;

#[inline(always)]
const fn splat(b: u8) -> u64 {
    (b as u64) * LO
}

#[inline(always)]
const fn zero_mask(x: u64) -> u64 {
    // Adding 127 to each low seven bits cannot carry across bytes.
    // Only a zero byte has neither its original nor its sum's high bit set.
    !(((x & !HI) + !HI) | x) & HI
}

pub fn count_byte(a: u8, bytes: &[u8]) -> usize {
    let (chunks, rest) = bytes.as_chunks::<8>();
    let mut count = 0;
    for &chunk in chunks {
        count += zero_mask(u64::from_ne_bytes(chunk) ^ splat(a)).count_ones() as usize;
    }
    count + rest.iter().filter(|&&b| b == a).count()
}

#[inline(always)]
fn first_match_offset(mask: u64) -> usize {
    if cfg!(target_endian = "little") {
        (mask.trailing_zeros() >> 3) as usize
    } else {
        (mask.leading_zeros() >> 3) as usize
    }
}

#[inline(always)]
fn last_match_offset(mask: u64) -> usize {
    if cfg!(target_endian = "little") {
        7 - (mask.leading_zeros() >> 3) as usize
    } else {
        7 - (mask.trailing_zeros() >> 3) as usize
    }
}

#[inline]
pub fn memchr(a: u8, s: &[u8]) -> Option<usize> {
    let sa = splat(a);
    let mut i = 0;
    let n = s.len();
    while i + 8 <= n {
        let w = u64::from_ne_bytes([
            s[i], s[i + 1], s[i + 2], s[i + 3], s[i + 4], s[i + 5], s[i + 6], s[i + 7],
        ]);
        let m = zero_mask(w ^ sa);
        if m != 0 {
            return Some(i + first_match_offset(m));
        }
        i += 8;
    }
    while i < n {
        if s[i] == a {
            return Some(i);
        }
        i += 1;
    }
    None
}

#[inline]
pub fn memrchr(a: u8, s: &[u8]) -> Option<usize> {
    let sa = splat(a);
    let mut i = s.len();
    while i >= 8 {
        let j = i - 8;
        let w = u64::from_ne_bytes([
            s[j], s[j + 1], s[j + 2], s[j + 3], s[j + 4], s[j + 5], s[j + 6], s[j + 7],
        ]);
        let m = zero_mask(w ^ sa);
        if m != 0 {
            return Some(j + last_match_offset(m));
        }
        i = j;
    }
    while i > 0 {
        i -= 1;
        if s[i] == a {
            return Some(i);
        }
    }
    None
}

#[inline]
pub fn memchr2(a: u8, b: u8, s: &[u8]) -> Option<usize> {
    if a == b {
        return memchr(a, s);
    }
    let (sa, sb) = (splat(a), splat(b));
    let mut i = 0;
    let n = s.len();
    while i + 8 <= n {
        let w = u64::from_ne_bytes([
            s[i], s[i + 1], s[i + 2], s[i + 3], s[i + 4], s[i + 5], s[i + 6], s[i + 7],
        ]);
        let m = zero_mask(w ^ sa) | zero_mask(w ^ sb);
        if m != 0 {
            return Some(i + first_match_offset(m));
        }
        i += 8;
    }
    while i < n {
        let x = s[i];
        if x == a || x == b {
            return Some(i);
        }
        i += 1;
    }
    None
}

#[inline]
pub fn memchr3(a: u8, b: u8, c: u8, s: &[u8]) -> Option<usize> {
    let (sa, sb, sc) = (splat(a), splat(b), splat(c));
    let mut i = 0;
    let n = s.len();
    while i + 8 <= n {
        let w = u64::from_ne_bytes([
            s[i], s[i + 1], s[i + 2], s[i + 3], s[i + 4], s[i + 5], s[i + 6], s[i + 7],
        ]);
        let m = zero_mask(w ^ sa) | zero_mask(w ^ sb) | zero_mask(w ^ sc);
        if m != 0 {
            return Some(i + first_match_offset(m));
        }
        i += 8;
    }
    while i < n {
        let x = s[i];
        if x == a || x == b || x == c {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Maximal lexicographical suffix under `<=` (`order = false`) or `>=` (`order = true`).
/// Returns `(critical_split_index, period)`.
fn maximal_suffix(arr: &[u8], rev_order: bool) -> (usize, usize) {
    let n = arr.len();
    let mut left = usize::MAX; // -1 via wrapping
    let mut right = 0usize;
    let mut k = 1usize;
    let mut p = 1usize;
    while right + k < n {
        let a = arr[right + k];
        let b = arr[left.wrapping_add(k)];
        let lt = if rev_order { a > b } else { a < b };
        if lt {
            right += k;
            k = 1;
            p = right.wrapping_sub(left);
        } else if a == b {
            if k != p {
                k += 1;
            } else {
                right += p;
                k = 1;
            }
        } else {
            left = right;
            right = left.wrapping_add(1);
            k = 1;
            p = 1;
        }
    }
    (left.wrapping_add(1), p)
}

/// Crochemore-Perrin Two-Way substring search: O(N + M) worst-case time, O(1) space,
/// accelerated with SWAR `memchr` anchor jumps on the needle's last byte.
pub fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    let m = needle.len();
    if m == 0 {
        return Some(0);
    }
    if m == 1 {
        return memchr(needle[0], hay);
    }
    if m > hay.len() {
        return None;
    }
    if m <= 4 {
        let first = needle[0];
        let last = needle[m - 1];
        let limit = hay.len() - m;
        let mut pos = 0;
        while pos <= limit {
            let rel = memchr(first, &hay[pos..=limit])?;
            let i = pos + rel;
            if hay[i + m - 1] == last && hay[i..i + m] == *needle {
                return Some(i);
            }
            pos = i + 1;
        }
        return None;
    }

    let (s1, p1) = maximal_suffix(needle, false);
    let (s2, p2) = maximal_suffix(needle, true);
    let (crit, mut period) = if s1 > s2 { (s1, p1) } else { (s2, p2) };
    let periodic = crit < m && needle[..crit] == needle[period..period + crit];
    if !periodic {
        period = crit.max(m - crit) + 1;
    }

    let last_byte = needle[m - 1];
    let limit = hay.len() - m;
    let mut pos = 0usize;
    let mut memory = 0usize;

    while pos <= limit {
        // Fast SWAR skip when memory == 0
        if memory == 0 && hay[pos + m - 1] != last_byte {
            let rel = memchr(last_byte, &hay[pos + m - 1..])?;
            pos += rel;
            if pos > limit {
                return None;
            }
        }
        let mut i = crit.max(memory);
        while i < m && needle[i] == hay[pos + i] {
            i += 1;
        }
        if i < m {
            pos += i - crit + 1;
            memory = 0;
            continue;
        }
        let mut j = crit;
        while j > memory && needle[j - 1] == hay[pos + j - 1] {
            j -= 1;
        }
        if j <= memory {
            return Some(pos);
        }
        pos += period;
        memory = if periodic { m - period } else { 0 };
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adjacent_bytes_do_not_share_matches() {
        for pair in 0..=u16::MAX {
            let [a, b] = pair.to_le_bytes();
            for i in 0..7 {
                let mut block = [2; 8];
                block[i] = a;
                block[i + 1] = b;
                assert_eq!(count_byte(0, &block), usize::from(a == 0) + usize::from(b == 0));
                assert_eq!(memrchr(0, &block), block.iter().rposition(|&x| x == 0));
                assert_eq!(memchr(0, &block), block.iter().position(|&x| x == 0));
            }
        }
    }

    #[test]
    fn swar_memchr_and_twoway() {
        let mut buf = [b'.'; 137];
        buf[0] = b'A';
        buf[7] = b'B';
        buf[8] = b'C';
        buf[63] = b'D';
        buf[64] = b'E';
        buf[136] = b'Z';
        assert_eq!(memchr(b'A', &buf), Some(0));
        assert_eq!(memchr(b'B', &buf), Some(7));
        assert_eq!(memchr(b'C', &buf), Some(8));
        assert_eq!(memchr(b'D', &buf), Some(63));
        assert_eq!(memchr(b'E', &buf), Some(64));
        assert_eq!(memchr(b'Z', &buf), Some(136));
        assert_eq!(memrchr(b'E', &buf), Some(64));
        assert_eq!(memrchr(b'A', &buf), Some(0));
        assert_eq!(memchr2(b'Z', b'E', &buf), Some(64));
        assert_eq!(memchr3(b'Z', b'X', b'D', &buf), Some(63));

        // Periodic & aperiodic Two-Way stress
        let hay = b"ababababababcababababababababc";
        assert_eq!(find(hay, b"abababc"), Some(6));
        assert_eq!(find(hay, b"abababababc"), Some(2));
        assert_eq!(find(b"aaaaaaaaaaaaaaaab", b"aaaaab"), Some(11));
        assert_eq!(find(b"short", b"longer"), None);
    }
}
