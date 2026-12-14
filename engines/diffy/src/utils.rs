//! Common utilities

use alloc::borrow::Cow;
use alloc::borrow::ToOwned;
use alloc::vec::Vec;

use crate::ParsePatchError;
use crate::patch::error::ParsePatchErrorKind;

/// Returns `true` if a byte must be quoted in a diff filename.
///
/// Matches git's behavior with all control characters
/// (0x00-0x1f), DEL (0x7f), double quote, and backslash.
pub(crate) fn byte_needs_quoting(b: u8) -> bool {
    b < 0x20 || b == 0x7f || b == b'"' || b == b'\\'
}

/// Write a diff filename byte using git's named or octal escapes.
pub(crate) fn fmt_escaped_byte(f: &mut impl core::fmt::Write, b: u8) -> core::fmt::Result {
    match b {
        b'\x07' => f.write_str("\\a"),
        b'\x08' => f.write_str("\\b"),
        b'\t' => f.write_str("\\t"),
        b'\n' => f.write_str("\\n"),
        b'\x0b' => f.write_str("\\v"),
        b'\x0c' => f.write_str("\\f"),
        b'\r' => f.write_str("\\r"),
        b'"' => f.write_str("\\\""),
        b'\\' => f.write_str("\\\\"),
        b if b < 0x20 || b == 0x7f => write!(f, "\\{:03o}", b),
        _ => f.write_char(b as char),
    }
}

/// Classifies byte/text lines into unique `u32` IDs via an open-addressed FxHash table.
pub struct Classifier<'a, T: ?Sized> {
    slots: Vec<u32>,
    entries: Vec<(u64, &'a T)>,
}

impl<'a, T: ?Sized + Text> Classifier<'a, T> {
    pub fn with_capacity(cap: usize) -> Self {
        let tbl = (cap.saturating_mul(2)).next_power_of_two().max(16);
        Self {
            slots: alloc::vec![u32::MAX; tbl],
            entries: Vec::with_capacity(cap),
        }
    }

    #[inline]
    fn fx_hash(bytes: &[u8]) -> u64 {
        const K: u64 = 0x517c_c1b7_2722_0a95;
        let mut h = 0u64;
        let mut b = bytes;
        while b.len() >= 8 {
            let w = u64::from_le_bytes(b[..8].try_into().unwrap());
            h = (h.rotate_left(5) ^ w).wrapping_mul(K);
            b = &b[8..];
        }
        if b.len() >= 4 {
            let w = u32::from_le_bytes(b[..4].try_into().unwrap()) as u64;
            h = (h.rotate_left(5) ^ w).wrapping_mul(K);
            b = &b[4..];
        }
        for &x in b {
            h = (h.rotate_left(5) ^ (x as u64)).wrapping_mul(K);
        }
        h
    }

    fn grow(&mut self) {
        let tbl = (self.slots.len() * 2).max(16);
        let mask = tbl - 1;
        self.slots.clear();
        self.slots.resize(tbl, u32::MAX);
        for (idx, &(h, _)) in self.entries.iter().enumerate() {
            let mut slot = (h as usize) & mask;
            while self.slots[slot] != u32::MAX {
                slot = (slot + 1) & mask;
            }
            self.slots[slot] = idx as u32;
        }
    }

    pub(crate) fn classify(&mut self, record: &'a T) -> u32 {
        if self.slots.is_empty() {
            self.slots.resize(16, u32::MAX);
        } else if (self.entries.len() + 1) * 10 >= self.slots.len() * 7 {
            self.grow();
        }
        let rb = record.as_bytes();
        let h = Self::fx_hash(rb);
        let mask = self.slots.len() - 1;
        let mut slot = (h as usize) & mask;
        loop {
            let cur = self.slots[slot];
            if cur == u32::MAX {
                let id = self.entries.len() as u32;
                self.entries.push((h, record));
                self.slots[slot] = id;
                return id;
            }
            let (eh, er) = self.entries[cur as usize];
            if eh == h && er.as_bytes() == rb {
                return cur;
            }
            slot = (slot + 1) & mask;
        }
    }

    pub fn classify_lines(&mut self, text: &'a T) -> (Vec<&'a T>, Vec<u32>) {
        LineIter::new(text)
            .map(|line| (line, self.classify(line)))
            .unzip()
    }
}

impl<T: ?Sized> Default for Classifier<'_, T> {
    fn default() -> Self {
        Self {
            slots: Vec::new(),
            entries: Vec::new(),
        }
    }
}

/// Iterator over the lines of a string, including the `\n` character.
pub struct LineIter<'a, T: ?Sized>(&'a T);

impl<'a, T: ?Sized> LineIter<'a, T> {
    pub fn new(text: &'a T) -> Self {
        Self(text)
    }
}

impl<'a, T: Text + ?Sized> Iterator for LineIter<'a, T> {
    type Item = &'a T;

    fn next(&mut self) -> Option<Self::Item> {
        if self.0.is_empty() {
            return None;
        }

        let end = if let Some(idx) = self.0.find("\n") {
            idx + 1
        } else {
            self.0.len()
        };

        let (line, remaining) = self.0.split_at(end);
        self.0 = remaining;
        Some(line)
    }
}

/// A helper trait for processing text like `str` and `[u8]`
/// Useful for abstracting over those types for parsing as well as breaking input into lines
pub trait Text: Ord + ToOwned {
    fn is_empty(&self) -> bool;
    fn len(&self) -> usize;
    fn starts_with(&self, prefix: &str) -> bool;
    fn strip_prefix(&self, prefix: &str) -> Option<&Self>;
    fn strip_suffix(&self, suffix: &str) -> Option<&Self>;
    fn split_at_exclusive(&self, needle: &str) -> Option<(&Self, &Self)>;
    fn find(&self, needle: &str) -> Option<usize>;
    fn split_at(&self, mid: usize) -> (&Self, &Self);
    fn as_str(&self) -> Option<&str>;
    fn as_bytes(&self) -> &[u8];

    /// Converts raw bytes into `Self::Owned`.
    ///
    /// Returns `None` if the bytes are not valid for this type
    /// (e.g. non-UTF-8 bytes for `str`).
    fn owned_from_bytes(bytes: Vec<u8>) -> Option<Self::Owned>;

    fn parse<T: core::str::FromStr>(&self) -> Option<T> {
        self.as_str().and_then(|s| s.parse().ok())
    }
}

impl Text for [u8] {
    fn is_empty(&self) -> bool {
        self.is_empty()
    }

    fn owned_from_bytes(bytes: Vec<u8>) -> Option<Vec<u8>> {
        Some(bytes)
    }

    fn len(&self) -> usize {
        self.len()
    }

    fn starts_with(&self, prefix: &str) -> bool {
        self.starts_with(prefix.as_bytes())
    }


    fn strip_prefix(&self, prefix: &str) -> Option<&Self> {
        self.strip_prefix(prefix.as_bytes())
    }

    fn strip_suffix(&self, suffix: &str) -> Option<&Self> {
        self.strip_suffix(suffix.as_bytes())
    }

    fn split_at_exclusive(&self, needle: &str) -> Option<(&Self, &Self)> {
        find_bytes(self, needle.as_bytes()).map(|idx| (&self[..idx], &self[idx + needle.len()..]))
    }

    fn find(&self, needle: &str) -> Option<usize> {
        find_bytes(self, needle.as_bytes())
    }

    fn split_at(&self, mid: usize) -> (&Self, &Self) {
        self.split_at(mid)
    }

    fn as_str(&self) -> Option<&str> {
        core::str::from_utf8(self).ok()
    }

    fn as_bytes(&self) -> &[u8] {
        self
    }

}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    match needle.len() {
        0 => Some(0),
        1 => find_byte(haystack, needle[0]),
        len if len > haystack.len() => None,
        needle_len => {
            let mut offset = 0;
            let mut haystack = haystack;

            while let Some(position) = find_byte(haystack, needle[0]) {
                offset += position;

                if let Some(haystack) = haystack.get(position..position + needle_len) {
                    if haystack == needle {
                        return Some(offset);
                    }
                } else {
                    return None;
                }

                haystack = &haystack[position + 1..];
                offset += 1;
            }

            None
        }
    }
}

#[inline]
fn find_byte(haystack: &[u8], byte: u8) -> Option<usize> {
    const LO: u64 = 0x0101_0101_0101_0101;
    const HI: u64 = 0x8080_8080_8080_8080;
    let mask = (byte as u64) * LO;
    let mut i = 0usize;
    while i + 8 <= haystack.len() {
        let w = u64::from_le_bytes(haystack[i..i + 8].try_into().unwrap()) ^ mask;
        let z = w.wrapping_sub(LO) & !w & HI;
        if z != 0 {
            return Some(i + (z.trailing_zeros() >> 3) as usize);
        }
        i += 8;
    }
    while i < haystack.len() {
        if haystack[i] == byte {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Decodes escape sequences in a quoted filename.
///
/// See [`byte_needs_quoting`] for the set of characters that
/// require quoting.
pub(crate) fn escaped_filename<T: Text + ?Sized>(
    filename: &T,
) -> Result<Cow<'_, T>, ParsePatchError> {
    if let Some(inner) = filename
        .strip_prefix("\"")
        .and_then(|s| s.strip_suffix("\""))
    {
        match decode_escaped(inner.as_bytes())? {
            None => Ok(Cow::Borrowed(inner)),
            Some(bytes) => T::owned_from_bytes(bytes)
                .map(Cow::Owned)
                .ok_or_else(|| ParsePatchErrorKind::InvalidUtf8Path.into()),
        }
    } else {
        let bytes = filename.as_bytes();
        if bytes.iter().any(|b| byte_needs_quoting(*b)) {
            return Err(ParsePatchErrorKind::InvalidCharInUnquotedFilename.into());
        }
        Ok(Cow::Borrowed(filename))
    }
}

fn decode_escaped(bytes: &[u8]) -> Result<Option<Vec<u8>>, ParsePatchError> {
    let mut result = Vec::new();
    let mut i = 0;
    let mut last_copy = 0;
    let mut needs_allocation = false;

    while i < bytes.len() {
        if bytes[i] == b'\\' {
            needs_allocation = true;
            result.extend_from_slice(&bytes[last_copy..i]);

            i += 1;
            if i >= bytes.len() {
                return Err(ParsePatchErrorKind::ExpectedEscapedChar.into());
            }

            let decoded = match bytes[i] {
                b'a' => b'\x07',
                b'b' => b'\x08',
                b'n' => b'\n',
                b't' => b'\t',
                b'v' => b'\x0b',
                b'f' => b'\x0c',
                b'r' => b'\r',
                b'\"' => b'\"',
                b'\\' => b'\\',
                // 3-digit octal: \0xx through \3xx (values 0x00–0xFF)
                c @ b'0'..=b'3' => {
                    if i + 2 >= bytes.len() {
                        return Err(ParsePatchErrorKind::InvalidEscapedChar.into());
                    }
                    let d1 = bytes[i + 1];
                    let d2 = bytes[i + 2];
                    if !(b'0'..=b'7').contains(&d1) || !(b'0'..=b'7').contains(&d2) {
                        return Err(ParsePatchErrorKind::InvalidEscapedChar.into());
                    }
                    i += 2;
                    (c - b'0') << 6 | (d1 - b'0') << 3 | (d2 - b'0')
                }
                _ => return Err(ParsePatchErrorKind::InvalidEscapedChar.into()),
            };
            result.push(decoded);
            i += 1;
            last_copy = i;
        } else if byte_needs_quoting(bytes[i]) {
            return Err(ParsePatchErrorKind::InvalidUnescapedChar.into());
        } else {
            i += 1;
        }
    }

    if needs_allocation {
        result.extend_from_slice(&bytes[last_copy..]);
        Ok(Some(result))
    } else {
        Ok(None)
    }
}
