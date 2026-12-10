//! Byte searches used by the port in place of platform-specific intrinsics.
pub fn memchr(a: u8, s: &[u8]) -> Option<usize> {
    s.iter().position(|&x| x == a)
}
pub fn memrchr(a: u8, s: &[u8]) -> Option<usize> {
    s.iter().rposition(|&x| x == a)
}
pub fn memchr2(a: u8, b: u8, s: &[u8]) -> Option<usize> {
    s.iter().position(|&x| x == a || x == b)
}
pub fn memchr3(a: u8, b: u8, c: u8, s: &[u8]) -> Option<usize> {
    s.iter().position(|&x| x == a || x == b || x == c)
}
pub fn find(s: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() { return Some(0); }
    s.windows(needle.len()).position(|w| w == needle)
}
