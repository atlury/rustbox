include!(env!("RUSTBOX_CMP_HELPER"));

extern "C" {
    fn reference(left: *const u8, n: usize, right: *const u8, m: usize, lines: *mut usize)
        -> usize;
}

fn check(left: &[u8], right: &[u8]) {
    let mut expected_lines = 0;
    let first = unsafe {
        reference(
            left.as_ptr(),
            left.len(),
            right.as_ptr(),
            right.len(),
            &mut expected_lines,
        )
    };
    let actual = cmp_first_difference(left, right);
    assert_eq!(actual, first);
    assert_eq!(cmp_prefix_newlines(&left[..actual]), expected_lines);
}

fn main() {
    let mut cases = 0u64;
    let mut short = vec![Vec::new()];
    let mut start = 0;
    for _ in 0..4 {
        let end = short.len();
        for i in start..end {
            for b in [0, b'\n', 0x80, 0xff] {
                let mut next = short[i].clone();
                next.push(b);
                short.push(next);
            }
        }
        start = end;
    }
    for a in &short {
        for b in &short {
            check(a, b);
            cases += 1;
        }
    }
    for n in [
        1usize, 7, 8, 9, 63, 64, 65, 255, 256, 257, 4095, 4096, 4097, 65537,
    ] {
        let left: Vec<_> = (0..n).map(|i| (i.wrapping_mul(131) >> 1) as u8).collect();
        let mut right = left.clone();
        check(&left, &right);
        cases += 1;
        for j in [0, n / 2, n - 1] {
            right[j] ^= 255;
            check(&left, &right);
            cases += 1;
            right[j] ^= 255;
            check(&left[..j], &right);
            check(&right, &left[..j]);
            cases += 2;
        }
    }
    println!("{cases}");
}
