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

// Exact suffix order by direct slice comparison, without the rotation
// reduction. Seed both induction paths with the same sorted LMS positions.
fn check_suffixes<T: Sym + Ord>(s: &[T], k: usize, sc: &mut Scratch) {
    let n = s.len();
    let mut want: Vec<_> = (0..n as u32).collect();
    want.sort_unstable_by_key(|&i| &s[i as usize..]);
    let mut sa = vec![u32::MAX; n];
    let flags = Types::new(s, vec![u64::MAX; 8]);
    let smaller = |i: usize| i + 1 < n && s[i..] < s[i + 1..];
    let mut count = vec![0; k];
    for (i, x) in s.iter().enumerate() {
        assert_eq!(flags.s(i), smaller(i));
        count[x.ix()] += 1;
    }
    for j in n..flags.0.len() * 64 {
        assert!(!flags.s(j));
    }
    sais_in(s, &mut sa, k, None, sc);
    assert_eq!(sa, want);
    let marked: Vec<_> = want
        .iter()
        .copied()
        .filter(|&v| {
            let i = v as usize;
            i > 0 && smaller(i) && !smaller(i - 1)
        })
        .collect();
    for flat in [false, true] {
        sa.fill(u32::MAX);
        sa[..marked.len()].copy_from_slice(&marked);
        stage3(
            s,
            &mut sa,
            marked.len(),
            &count,
            &mut vec![u32::MAX; k],
            flat,
        );
        assert_eq!(sa, want);
    }
}

fn induction_cases() {
    let mut sc = Scratch::default();
    let mut cases = 0;
    let mut check = |s: &[u8]| {
        check_suffixes(s, 4, &mut sc);
        let reduced: Vec<_> = s.iter().map(|&x| u32::from(x) * 257).collect();
        check_suffixes(&reduced, 772, &mut sc);
        cases += 2;
    };
    for n in 1..=9 {
        for v in 0..3usize.pow(n) {
            check(
                &(0..n)
                    .map(|i| (v / 3usize.pow(i) % 3) as u8)
                    .collect::<Vec<_>>(),
            );
        }
    }
    for n in [63, 64, 65, 127, 128, 129, 193, 257] {
        for j in 0..n {
            for x in [0, 2] {
                let mut s = vec![1; n];
                s[j] = x;
                check(&s);
            }
        }
    }
    println!("INDUCTION_PASS {cases}");
}

// A unique first byte fixes the least rotation. Long common prefixes
// exercise depth fallback while a small budget forces an early retry.
fn direct_cases() {
    let mut sc = Scratch::default();
    for n in [16383, 16384, 16385, 32769] {
        let mut a: Vec<_> = (0..n)
            .map(|i| {
                if i % 67 == 66 {
                    4 + ((i / 67) % 251) as u8
                } else {
                    // Exercise both odd and even two-byte bucket indices.
                    1 + ((i % 2) * (1 + n % 2)) as u8
                }
            })
            .collect();
        a[0] = 0;
        let mut cyc = vec![];
        cyclic_from(&a, 0, &mut cyc);
        let ty = Types::new(&a, vec![]);
        let mut sorted: Vec<_> = (0..n as u32).collect();
        sorted.sort_unstable_by_key(|&i| &a[i as usize..]);
        let marks: Vec<_> = sorted
            .iter()
            .copied()
            .filter(|&p| ty.lms(p as usize))
            .collect();
        let mut sa = vec![u32::MAX; n];
        let mut budget = 0;
        assert_eq!(
            sort_lms_direct(&cyc, n, &ty, &mut sa, 100, &mut budget, &mut sc),
            None
        );
        assert!(budget < 0);
        let mut budget = n as isize * 128;
        assert_eq!(
            sort_lms_direct(&cyc, n, &ty, &mut sa, 100, &mut budget, &mut sc),
            Some(marks.len())
        );
        assert!(sa[..marks.len()] == marks, "direct LMS order at length {n}");
        for pct in [0, 60, 100] {
            sais_in(&a, &mut sa, 256, Some((&cyc, pct)), &mut sc);
            assert_eq!(sa, sorted);
        }
    }
    println!("DIRECT_PASS");
}

fn main() {
    induction_cases();
    direct_cases();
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
