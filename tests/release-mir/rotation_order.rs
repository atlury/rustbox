// Compile the production sorter in place so the probe can call its private helpers.
#![forbid(unsafe_code)]
#![allow(dead_code)]
include!("../../engines/compcol/src/bwt/sais.rs");

fn check_block(s: &[u8], ws: &mut Workspace) {
    let n = s.len();
    let doubled = s.repeat(2);
    let m = (0..n).min_by_key(|&i| &doubled[i..i + n]).unwrap();
    assert_eq!(least_rotation(s).0, m);
    let w = &doubled[m..m + n];
    let mut suffixes: Vec<_> = (0..n).collect();
    suffixes.sort_unstable_by_key(|&i| &w[i..]);
    let period = (1..=n)
        .find(|&p| n % p == 0 && s[p..] == s[..n - p])
        .unwrap();
    assert_eq!(n - suffixes[0], period);
    let cycled = w.repeat(2);
    assert!(
        suffixes
            .windows(2)
            .all(|a| cycled[a[0]..a[0] + n] <= cycled[a[1]..a[1] + n])
    );
    if period < n {
        assert_eq!(sort_rotations_in(s, ws), Err(period));
    } else {
        assert_eq!(sort_rotations_in(s, ws), Ok(m));
        assert!(ws.rotated(n).1.iter().map(|&i| i as usize).eq(suffixes));
    }
}

fn main() {
    let mut ws = Workspace::default();
    let mut blocks = 0;
    for n in 1..=14 {
        for v in 0..1u32 << n {
            check_block(
                &(0..n).map(|i| ((v >> i) & 1) as u8).collect::<Vec<_>>(),
                &mut ws,
            );
            blocks += 1;
        }
    }
    let mut scans = 0;
    for b in 0..=255u8 {
        for hits in 0..256 {
            // A matching byte followed by XOR 1 can cause a spurious later high bit.
            let mut a = [b ^ 1; 17];
            for i in 0..8 {
                if hits & (1 << i) != 0 {
                    a[i + 1] = b;
                }
            }
            a[16] = b;
            for p in [0, 1, 2, 8, 9, 10, 16, 17, 18] {
                let expected = (p..a.len()).find(|&i| a[i] == b).unwrap_or(a.len());
                assert_eq!(next_byte(&a, b, p), expected);
                scans += 1;
            }
        }
    }
    let mut comparisons = 0;
    let mut queries = 0;
    for n in [1, 2, 63, 64, 65, 127, 128, 129, 193, 257] {
        for seed in 0..16 {
            let a: Vec<_> = (0..n)
                .map(|i| ((i * 13 + i * i * seed / 17) % (seed + 1)) as u8)
                .collect();
            check_block(&a, &mut ws);
            blocks += 1;
            let mut cyc = vec![];
            cyclic_from(&a, 0, &mut cyc);
            let mut direct = Direct {
                cyc: &cyc,
                n,
                budget: 0,
                stack: vec![],
                keys: vec![],
                deep: vec![],
                deep_count: 0,
                next: vec![],
                depth: vec![],
            };
            let ty = Types::new(&a, vec![]);
            let small = |i: usize| i + 1 < n && a[i..] < a[i + 1..];
            let expected: Vec<_> = (1..n).filter(|&i| small(i) && !small(i - 1)).collect();
            assert_eq!(ty.lms_count(), expected.len());
            assert!(ty.lms_positions().eq(expected.iter().copied()));
            for x in 0..n {
                for y in [x, (x + 1) % n, n - x - 1] {
                    let at = (0..32).find(|&i| a[(x + i) % n] != a[(y + i) % n]);
                    let want = at.map(|i| a[(x + i) % n] < a[(y + i) % n]);
                    direct.budget = 4;
                    assert_eq!(direct.rotation_less(x, y, 0), want);
                    assert_eq!(direct.budget, 4 - (at.unwrap_or(32) / 8) as isize);
                    comparisons += 1;
                }
                assert_eq!(ty.s(x), small(x));
                assert_eq!(ty.lms(x), expected.contains(&x));
                for lo in [0, x / 2, x.saturating_sub(64), x, x + 1] {
                    let want = expected.iter().rev().copied().find(|&i| lo <= i && i <= x);
                    assert_eq!(prev_lms(&ty, x, lo, &mut 1000), want);
                    queries += 1;
                }
            }
        }
    }
    println!(
        "SUFFIX_PASS {blocks} blocks {scans} scans {queries} queries {comparisons} comparisons"
    );
}
