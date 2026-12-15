// Append to a temporary copy of bytes.rs so the test can call its private function.
#[test]
fn suffix_contract() {
    fn period(w: &[u8]) -> usize {
        (1..=w.len()).find(|&p| w[p..] == w[..w.len() - p]).unwrap()
    }
    for (base, limit) in [(2usize, 16), (3, 10)] {
        for len in 1..=limit {
            for mut code in 0..base.pow(len) {
                let x: Vec<_> = (0..len)
                    .map(|_| {
                        let digit = code % base;
                        code /= base;
                        (digit * 255 / (base - 1)) as u8
                    })
                    .collect();
                let reversed: Vec<_> = x.iter().map(|b| !b).collect();
                let mut cut = 0;
                for (word, rev) in [(&x, false), (&reversed, true)] {
                    let start = (0..word.len()).max_by_key(|&j| &word[j..]).unwrap();
                    assert_eq!(
                        maximal_suffix(&x, rev),
                        (start, period(&x[start..])),
                        "{x:?}"
                    );
                    cut = cut.max(start);
                }
                let p = period(&x);
                assert!(cut < p);
                // Each smaller shift must disagree somewhere across the split.
                for d in 1..p {
                    assert!(
                        (0..cut).any(|j| { j + d >= cut && j + d < x.len() && x[j] != x[j + d] }),
                        "{x:?} {cut} {d}"
                    );
                }
            }
        }
    }
}
