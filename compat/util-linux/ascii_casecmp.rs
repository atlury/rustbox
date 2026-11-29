// SPDX-License-Identifier: LGPL-2.1-or-later
fn rustbox_ascii_casecmp(limit: usize, read_pair: impl Fn(usize) -> (u8, u8)) -> i32 {
    for at in 0..limit {
        let (a, b) = read_pair(at);
        let x = a.to_ascii_lowercase();
        let y = b.to_ascii_lowercase();
        if x != y || x == 0 {
            return i32::from(x) - i32::from(y);
        }
    }
    0
}
