// Test-only observations of the reduction pass. Derive every boundary
// from raw suffix comparisons, independently of the packed type table.
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
static COUNTS: [AtomicUsize; 5] = [const { AtomicUsize::new(0) }; 5];

fn oracle<T: Sym>(s: &[T], induced: &[u32]) -> (Vec<u32>, Vec<u32>) {
    let t: Vec<_> = s.iter().map(|c| c.ix()).collect();
    let small = |i| t[i..] < t[i + 1..];
    let mut marks: Vec<_> = (1..t.len())
        .filter(|&i| small(i) && !small(i - 1))
        .collect();
    assert_eq!(induced.len(), marks.len());
    let keys: Vec<_> = marks
        .iter()
        .enumerate()
        .map(|(i, &p)| {
            if let Some(&q) = marks.get(i + 1) {
                let mut key = t[p..=q].to_vec();
                key.push(usize::MAX);
                key
            } else {
                t[p..].to_vec()
            }
        })
        .collect();
    let mut dict = keys.clone();
    dict.sort_unstable();
    dict.dedup();
    let reduced: Vec<_> = keys
        .into_iter()
        .map(|k| dict.binary_search(&k).unwrap() as u32)
        .collect();
    let actual: Vec<_> = induced
        .iter()
        .map(|&i| reduced[marks.binary_search(&(i as usize)).unwrap()])
        .collect();
    let mut ranks = reduced.clone();
    ranks.sort_unstable();
    assert_eq!(actual, ranks, "initial substring order");
    let mut sources = induced.to_vec();
    sources.sort_unstable();
    assert!(
        sources
            .iter()
            .map(|&i| i as usize)
            .eq(marks.iter().copied())
    );
    COUNTS[if marks.is_empty() {
        0
    } else if marks.len() == dict.len() {
        1
    } else {
        2
    }]
    .fetch_add(1, Relaxed);
    COUNTS[3].fetch_add(marks.len(), Relaxed);
    for a in dict.windows(2) {
        if a[1].last() == Some(&usize::MAX) && a[0].starts_with(&a[1][..a[1].len() - 1]) {
            COUNTS[4].fetch_add(1, Relaxed);
        }
    }
    marks.sort_unstable_by_key(|&i| &t[i..]);
    (reduced, marks.into_iter().map(|i| i as u32).collect())
}

fn report() {
    let totals = COUNTS.each_ref().map(|x| x.load(Relaxed));
    assert!(totals.iter().all(|&v| v > 0));
    println!("NAMING_PASS {totals:?}");
}
