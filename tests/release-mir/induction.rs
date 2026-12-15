// Observe the two scans before naming or final comparison can hide a bad slot.
static PASSES: [AtomicUsize; 9] = [const { AtomicUsize::new(0) }; 9];

fn scans<T: Sym>(
    t: &[T],
    front: &[u32],
    sa: &[u32],
    first: bool,
    flat: bool,
    writes: &[(usize, usize, usize, u32)],
) {
    let n = t.len();
    assert_eq!((front.len(), sa.len()), (n, n));
    let text: Vec<_> = t.iter().map(|x| x.ix()).collect();
    let small: Vec<_> = (0..n).map(|i| text[i..] < text[i + 1..]).collect();
    let mark = |i: usize| i > 0 && small[i] && !small[i - 1];
    // For each symbol, L suffixes occupy the left edge. The right edge holds
    // the original seeds. Zero may mean an empty cell or the actual suffix 0.
    let mut slots: Vec<_> = (0..n).collect();
    let class = |i| (text[i], small[i], mark(i));
    slots.sort_unstable_by_key(|&i| class(i));
    let mut f = vec![0; n + 1];
    let mut r = vec![0; n + 1];
    let mut live = Vec::new();
    for (k, &i) in slots.iter().enumerate() {
        let j = sa[k] as usize;
        assert!(j < n, "unfinished reverse slot");
        assert_eq!((text[j], small[j]), (text[i], small[i]), "reverse bucket");
        assert_eq!(r[j], 0, "duplicate suffix");
        r[j] = k + 1;
        let raw = front[k];
        if small[i] && !mark(i) {
            assert_eq!(raw, !0, "vacancy");
            continue;
        }
        let p = raw.min(!raw) as usize;
        assert!(p < n, "forward index");
        assert_eq!(class(p), class(i), "forward bucket");
        assert_eq!(
            raw,
            if p > 0 && small[p - 1] {
                p as u32
            } else {
                !(p as u32)
            },
            "marker"
        );
        assert_eq!(f[p], 0, "duplicate forward slot");
        f[p] = k + 1;
        live.push(p);
    }
    for i in 0..n {
        assert_eq!(f[i] != 0, !small[i] || mark(i), "forward coverage");
    }
    // Reconstruct the expected stores from suffix types and occupied ranks.
    // The last suffix has the empty suffix as its source. Neither the cursor
    // table nor the sign bits decide which writes the reference expects.
    let mut stores = writes.iter();
    let mut totals = [0; 4];
    let mut expect = |back: bool, p: usize| {
        if p == 0 || small[p - 1] != back {
            return;
        }
        let rank = if back { &r } else { &f };
        let q = p - 1;
        let src = if p == n { n } else { rank[p] - 1 };
        let dst = rank[q] - 1;
        let flip = (q > 0 && small[q - 1]) != back;
        let value = if flip { !(q as u32) } else { q as u32 };
        assert_eq!(
            stores.next(),
            Some(&(src, p, dst, value)),
            "predecessor store"
        );
        if p < n {
            assert!(if back { dst < src } else { src < dst }, "scan direction");
            totals[2 * usize::from(back) + usize::from(text[q] == text[p])] += 1;
        }
    };
    expect(false, n);
    for &p in &live {
        expect(false, p);
    }
    for &p in sa.iter().rev() {
        expect(true, p as usize);
    }
    assert_eq!(writes.len(), n);
    assert!(stores.next().is_none());
    for (counter, total) in PASSES[5..].iter().zip(totals) {
        counter.fetch_add(total, Relaxed);
    }
    // An empty tail ranks first. Otherwise equal-symbol predecessors must
    // retain the order of the slots from which they were induced.
    for w in live.windows(2) {
        let [a, b] = [w[0], w[1]];
        if text[a] == text[b] && small[a] == small[b] {
            if small[a] {
                if first {
                    assert!(a > b, "seed insertion");
                } else {
                    assert!(text[a..] < text[b..], "seed order");
                }
            } else {
                assert!(f[a + 1] < f[b + 1], "forward stability");
            }
        }
    }
    for w in sa.windows(2) {
        let [a, b] = [w[0] as usize, w[1] as usize];
        if text[a] == text[b] && small[a] == small[b] {
            if small[a] {
                assert!(r[a + 1] < r[b + 1], "reverse stability");
            } else {
                assert!(f[a] < f[b] && f[a + 1] < f[b + 1], "L order");
            }
        }
    }
    PASSES[if first {
        0
    } else if flat {
        2
    } else {
        1
    }]
    .fetch_add(1, Relaxed);
    PASSES[3].fetch_add(live.len(), Relaxed);
    PASSES[4].fetch_add(n, Relaxed);
}

fn report_scans() {
    let totals = PASSES.each_ref().map(|x| x.load(Relaxed));
    assert!(totals.iter().all(|&n| n > 0));
    println!("SCAN_PASS {totals:?}");
}
