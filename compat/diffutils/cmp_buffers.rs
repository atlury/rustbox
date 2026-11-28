// SPDX-License-Identifier: GPL-3.0-or-later
fn cmp_first_difference(left: &[u8], right: &[u8]) -> usize {
    if left == right {
        return left.len();
    }
    left.iter()
        .zip(right)
        .position(|(a, b)| a != b)
        .unwrap_or(left.len().min(right.len()))
}

fn cmp_prefix_newlines(prefix: &[u8]) -> usize {
    prefix.iter().filter(|&&byte| byte == b'\n').count()
}
