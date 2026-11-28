// SPDX-License-Identifier: GPL-3.0-or-later
include!("script_runs.rs");

extern "C" {
    fn canonical_script(
        a: *const bool, n: usize, b: *const bool, m: usize, ed: bool,
        output: *mut [isize; 4], capacity: usize,
    ) -> usize;
}

fn check(old: &[bool], new: &[bool]) {
    let pad = |bits: &[bool]| {
        let mut v = vec![false];
        v.extend_from_slice(bits);
        v.push(false);
        v
    };
    let a = pad(old);
    let b = pad(new);
    for ed in [false, true] {
        let mut expected = vec![[0isize; 4]; old.len() + new.len() + 1];
        let count = unsafe {
            canonical_script(a.as_ptr(), old.len(), b.as_ptr(), new.len(), ed,
                             expected.as_mut_ptr(), expected.len())
        };
        assert!(count <= expected.len());
        expected.truncate(count);
        let mut actual = Vec::new();
        diff_script_runs(old, new, ed, |i, j, d, a| {
            actual.push([i as isize, j as isize, d as isize, a as isize]);
        });
        actual.reverse(); // The production adapter prepends each record.
        assert_eq!(actual, expected, "old={old:?} new={new:?} ed={ed}");
    }
}

fn main() {
    let mut groups = vec![Vec::new(); 9];
    for len in 0..=8 {
        for mask in 0..(1usize << len) {
            let bits: Vec<bool> = (0..len).map(|i| mask & (1 << i) != 0).collect();
            groups[bits.iter().filter(|&&v| !v).count()].push(bits);
        }
    }
    let mut pairs = 0;
    for group in &groups {
        for a in group {
            for b in group {
                check(a, b);
                pairs += 1;
            }
        }
    }
    let mut seed = 5371u32;
    let mut draw = || {
        seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
        (seed >> 16) as usize
    };
    for _ in 0..4096 {
        let mut a = Vec::new();
        let mut b = Vec::new();
        let matches = draw() % 41;
        for i in 0..=matches {
            a.extend(std::iter::repeat(true).take(draw() % 12));
            b.extend(std::iter::repeat(true).take(draw() % 12));
            if i < matches {
                a.push(false);
                b.push(false);
            }
        }
        check(&a, &b);
        pairs += 1;
    }
    let changed = vec![true; 4096];
    let same = vec![false; 4096];
    for (a, b) in [(&changed[..], &[][..]), (&[][..], &changed[..]),
                   (&changed[..], &changed[..]), (&same[..], &same[..])] {
        check(a, b);
        pairs += 1;
    }
    println!("{}", pairs * 2);
}
