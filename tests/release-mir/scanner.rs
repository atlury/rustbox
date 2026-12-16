#![forbid(unsafe_code)]
use Re::*;
use rustbox_sedes::scanner::{ScannerRegex as Re, build_minimized_dfa};

// Bit i represents the input position just before byte i. No derivatives or DFA.
fn reach(re: &Re, w: &[u8], pos: u16) -> u16 {
    match re {
        Null => 0,
        Empty => pos,
        Set(s) => w.iter().enumerate().fold(0, |m, (i, &b)| {
            if s[b as usize / 64] & (1 << (b % 64)) != 0 {
                m | ((pos & (1 << i)) << 1)
            } else {
                m
            }
        }),
        Cat(xs) => xs.iter().fold(pos, |m, x| reach(x, w, m)),
        Alt(xs) => xs.iter().fold(0, |m, x| m | reach(x, w, pos)),
        Star(x) => {
            let mut m = pos;
            loop {
                let n = m | reach(x, w, m);
                if m == n {
                    return m;
                }
                m = n;
            }
        }
    }
}
fn accepts(re: &Re, w: &[u8]) -> bool {
    reach(re, w, 1) & (1 << w.len()) != 0
}
fn expr(seed: &mut u32, depth: usize) -> Re {
    *seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
    let code = *seed >> 8;
    let mut child = || expr(seed, depth - 1);
    match code % if depth == 0 { 8 } else { 17 } {
        0 => Null,
        1 => Empty,
        2 => Set([0; 4]),
        3 => Set([1, 0, 0, 1 << 63]),
        4 => Set([!0; 4]),
        5..=7 => Re::byte([0, 97, 255][code as usize % 3]),
        8..=10 => Cat((0..code / 32 % 4).map(|_| child()).collect()),
        11..=14 => Alt((0..code / 32 % 4).map(|_| child()).collect()),
        _ => Star(Box::new(child())),
    }
}
fn main() {
    tables();
    let mut seed = 883;
    let mut total = 0;
    for _ in 0..4096 {
        let a = expr(&mut seed, 4);
        let b = expr(&mut seed, 3);
        let leaves = vec![a.clone(), b.clone(), a.clone()];
        let rules = [
            (7, a.clone()),
            (2, b.clone()),
            (9, Star(Box::new(a.clone()))),
        ];
        let dfa = build_minimized_dfa(&rules, 2048).unwrap();
        let cases = [
            (Re::star(a.clone()), rules[2].1.clone()),
            (Re::cat(leaves.clone()), Cat(leaves.clone())),
            (Re::alt(leaves.clone()), Alt(leaves)),
        ];
        for byte in 0..=255u8 {
            assert_eq!(a.deriv(byte).nullable(), accepts(&a, &[byte]));
        }
        for mut i in 0..121 {
            let mut buf = [0; 4];
            let mut n = 0;
            while i != 0 {
                i -= 1;
                buf[n] = [0, 97, 255][i % 3];
                n += 1;
                i /= 3;
            }
            let w = &buf[..n];
            for (norm, original) in &cases {
                assert_eq!(accepts(norm, w), accepts(original, w));
            }
            if n > 0 {
                assert_eq!(accepts(&a.deriv(w[0]), &w[1..]), accepts(&a, w));
            }
            let mut state = 1;
            for &c in w {
                if state != 0 {
                    state = dfa[state - 1].trans[c as usize] as usize;
                }
            }
            let got = if state == 0 { 0 } else { dfa[state - 1].accept };
            let want = rules.iter().find(|(_, r)| accepts(r, w)).map_or(0, |r| r.0);
            assert_eq!(got, want, "{rules:?} {w:?}");
            total += 1;
        }
    }
    assert!(build_minimized_dfa(&[], 0).is_none());
    println!("checked {total} scanner inputs");
}
// Independently compile the rules to an epsilon NFA and explore the product
// with the release table, including the implicit dead state.
#[derive(Default)]
struct Nfa {
    eps: Vec<u128>,
    edges: Vec<(usize, [u64; 4], usize)>,
}

impl Nfa {
    fn node(&mut self) -> usize {
        assert!(self.eps.len() < 128);
        self.eps.push(0);
        self.eps.len() - 1
    }
    fn connect(&mut self, r: &Re, p: usize, q: usize) {
        match r {
            Null => (),
            Empty => self.eps[p] |= 1 << q,
            Set(s) => self.edges.push((p, *s, q)),
            Cat(xs) => {
                let mut at = p;
                for x in xs {
                    let end = self.node();
                    self.connect(x, at, end);
                    at = end;
                }
                self.eps[at] |= 1 << q;
            }
            Alt(xs) => {
                for x in xs {
                    self.connect(x, p, q)
                }
            }
            Star(x) => {
                let cycle = self.node();
                self.eps[p] |= 1 << cycle;
                self.connect(x, cycle, cycle);
                self.eps[cycle] |= 1 << q;
            }
        }
    }
    fn closure(&self, mut seen: u128) -> u128 {
        let mut todo = seen;
        while todo != 0 {
            let fresh = self.eps[todo.trailing_zeros() as usize] & !seen;
            todo = (todo & (todo - 1)) | fresh;
            seen |= fresh;
        }
        seen
    }
}

fn compare(rules: &[(usize, Re)]) -> usize {
    use std::collections::BTreeSet;
    let mut g = Nfa::default();
    let start = g.node();
    let mut labels = vec![];
    for (id, r) in rules {
        let end = g.node();
        g.connect(r, start, end);
        labels.push((*id, end));
    }
    let table = build_minimized_dfa(rules, 2048).unwrap();
    let mut seen = BTreeSet::new();
    let mut todo = vec![(g.closure(1), 1usize)];
    while let Some((mask, i)) = todo.pop() {
        if !seen.insert((mask, i)) {
            continue;
        }
        let label = labels
            .iter()
            .find(|(_, n)| mask & (1 << n) != 0)
            .map_or(0, |x| x.0);
        assert_eq!(label, if i == 0 { 0 } else { table[i - 1].accept });
        for c in 0..256 {
            let mut to = 0;
            for &(p, s, q) in &g.edges {
                if mask & (1 << p) != 0 && s[c / 64] & (1 << (c % 64)) != 0 {
                    to |= 1 << q;
                }
            }
            let pair = (
                g.closure(to),
                if i == 0 {
                    0
                } else {
                    table[i - 1].trans[c] as usize
                },
            );
            if !seen.contains(&pair) && !todo.contains(&pair) {
                todo.push(pair);
            }
        }
    }
    for i in 1..=table.len() {
        assert!(seen.iter().any(|&(_, n)| n == i));
    }
    // Repeatedly distinguish pairs by output or by a distinguishing suffix.
    let label = |i: usize| if i == 0 { 0 } else { table[i - 1].accept };
    let next = |i: usize, b: usize| {
        if i == 0 {
            0
        } else {
            table[i - 1].trans[b] as usize
        }
    };
    let mut same = vec![vec![true; table.len() + 1]; table.len() + 1];
    loop {
        let mut changed = false;
        for i in 1..=table.len() {
            for j in 0..i {
                if same[i][j]
                    && (label(i) != label(j) || (0..256).any(|b| !same[next(i, b)][next(j, b)]))
                {
                    same[i][j] = false;
                    same[j][i] = false;
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }
    for i in 1..=table.len() {
        for j in 0..i {
            assert!(!same[i][j] || i == 1 && j == 0 && table.len() == 1);
        }
    }
    seen.len()
}
fn tables() {
    let mut seed = 1139;
    let mut pairs = compare(&[]);
    for _ in 0..1024 {
        let rules = [
            (51, expr(&mut seed, 4)),
            (2, expr(&mut seed, 4)),
            (17, expr(&mut seed, 4)),
        ];
        pairs += compare(&rules);
    }
    let r = [(1, Re::byte(42))];
    assert!(build_minimized_dfa(&r, 2).is_none());
    assert!(build_minimized_dfa(&r, 3).is_some());
    let rules: Vec<_> = (0..=255u8).map(|c| (c as usize + 1, Re::byte(c))).collect();
    let t = build_minimized_dfa(&rules, 258).unwrap();
    assert_eq!(t.len(), 257);
    for b in 0..256 {
        let last = &t[t[0].trans[b] as usize - 1];
        assert_eq!(last.accept, b + 1);
        assert_eq!(last.trans, [0; 256]);
    }
    println!("product {pairs} pairs");
}
