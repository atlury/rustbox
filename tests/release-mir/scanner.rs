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
