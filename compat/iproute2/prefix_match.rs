// SPDX-License-Identifier: GPL-2.0-only
// IPRoute2 lib/utils.c returns -1 for a differing complete word and 1 for
// a differing bit in the remaining word. Address bytes are in network order.
#[no_mangle]
pub unsafe extern "C" fn inet_addr_match(a: *const inet_prefix, b: *const inet_prefix, bits: i32) -> i32 {
    if !(0..=2048).contains(&bits) {
        return -1;
    }
    if bits == 0 {
        return 0;
    }
    let left = unsafe { core::ptr::addr_of!((*a).data) }.cast::<u8>();
    let right = unsafe { core::ptr::addr_of!((*b).data) }.cast::<u8>();
    prefix_match_by(bits as usize, |i| unsafe { *left.add(i) ^ *right.add(i) })
}

fn prefix_match_by(bits: usize, difference: impl Fn(usize) -> u8) -> i32 {
    let whole_word_bytes = (bits / 32) * 4;
    if (0..whole_word_bytes).any(|i| difference(i) != 0) {
        return -1;
    }
    let whole_bytes = bits / 8;
    if (whole_word_bytes..whole_bytes).any(|i| difference(i) != 0) {
        return 1;
    }
    let tail_bits = bits % 8;
    i32::from(tail_bits != 0 && difference(whole_bytes) >> (8 - tail_bits) != 0)
}
