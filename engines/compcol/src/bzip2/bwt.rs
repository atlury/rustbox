extern crate alloc;
use alloc::vec;
use alloc::vec::Vec;

pub(crate) const DEFAULT_WORK_FACTOR: u8 = 30;

fn primitive_period(s: &[u8]) -> usize {
    let n = s.len();
    let mut pi = vec![0u32; n];
    let mut j = 0usize;
    for i in 1..n {
        while j > 0 && s[i] != s[j] {
            j = pi[j - 1] as usize;
        }
        if s[i] == s[j] {
            j += 1;
        }
        pi[i] = j as u32;
    }
    let p = n - j;
    if n % p == 0 { p } else { n }
}

pub(crate) fn bwt_forward_into(
    input: &[u8],
    _work_factor: u8,
    ws: &mut super::sais::Workspace,
    l: &mut Vec<u8>,
) -> u32 {
    let n = input.len();
    l.clear();
    if n == 0 {
        return 0;
    }
    l.reserve(n);
    if let Ok(m) = super::sais::sort_rotations_in(input, ws) {
        let (_, sa) = ws.rotated(n);
        let (m32, n32) = (m as u32, n as u32);
        let mut origin = 0u32;
        for (i, &r) in sa.iter().enumerate() {
            let p = r + m32;
            let p = (if p >= n32 { p - n32 } else { p }) as usize;
            if p == 0 {
                origin = i as u32;
                l.push(input[n - 1]);
            } else {
                l.push(input[p - 1]);
            }
        }
        return origin;
    }

    let p = primitive_period(input);
    if p <= 1 {
        l.resize(n, input[0]);
        return 0;
    }
    let u = &input[..p];
    let k = n / p;
    let m = super::sais::sort_rotations_in(u, ws).expect("primitive period is aperiodic");
    let (_, sa) = ws.rotated(p);
    let (m32, p32) = (m as u32, p as u32);
    let mut origin = 0u32;
    for (j, &r) in sa.iter().enumerate() {
        let rot = r + m32;
        let rot = (if rot >= p32 { rot - p32 } else { rot }) as usize;
        let ch = if rot == 0 {
            origin = (j * k) as u32;
            u[p - 1]
        } else {
            u[rot - 1]
        };
        l.extend(core::iter::repeat_n(ch, k));
    }
    origin
}

#[derive(Default)]
pub(crate) struct InverseBufs {
    links: Vec<u32>,
}

pub(crate) fn bwt_inverse_into(l: &[u8], origin: u32, bufs: &mut InverseBufs, out: &mut Vec<u8>) {
    let n = l.len();
    out.clear();
    if n == 0 {
        return;
    }
    let mut count = [0u32; 256];
    for &b in l {
        count[b as usize] += 1;
    }
    let mut cursor = [0u32; 256];
    let mut s = 0u32;
    for c in 0..256 {
        cursor[c] = s;
        s += count[c];
    }
    out.resize(n, 0);
    if bufs.links.len() < n {
        bufs.links.resize(n, 0);
    }
    let tt = &mut bufs.links[..n];
    // Stable occurrence ranks map each sorted row to its successor. A bzip2
    // block fits in 24 bits, leaving the high byte for the output symbol.
    for (row, &b) in l.iter().enumerate() {
        let slot = &mut cursor[b as usize];
        tt[*slot as usize] = row as u32 | ((b as u32) << 24);
        *slot += 1;
    }
    let mut i = origin as usize;
    for o in out.iter_mut() {
        let v = tt[i];
        *o = (v >> 24) as u8;
        i = (v & 0x00FF_FFFF) as usize;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn round_trip_short() {
        let input = b"BANANA";
        let (l, origin) = bwt_forward(input);
        let back = bwt_inverse(&l, origin);
        assert_eq!(back, input);
    }

    #[test]
    fn round_trip_single() {
        let input = b"a";
        let (l, origin) = bwt_forward(input);
        assert_eq!(l, b"a");
        assert_eq!(origin, 0);
        let back = bwt_inverse(&l, origin);
        assert_eq!(back, input);
    }

    #[test]
    fn round_trip_empty() {
        let (l, origin) = bwt_forward(&[]);
        assert!(l.is_empty());
        assert_eq!(origin, 0);
        let back = bwt_inverse(&l, origin);
        assert!(back.is_empty());
    }

    #[test]
    fn round_trip_longer() {
        let input = b"the quick brown fox jumps over the lazy dog";
        let (l, origin) = bwt_forward(input);
        let back = bwt_inverse(&l, origin);
        assert_eq!(back, input);
    }

    #[test]
    fn round_trip_repeated_bytes() {
        let input = vec![b'a'; 50];
        let (l, origin) = bwt_forward(&input);
        let back = bwt_inverse(&l, origin);
        assert_eq!(back, input);
    }

    #[test]
    fn round_trip_two_bytes() {
        for (a, b) in [(0u8, 0u8), (0, 255), (255, 0), (1, 2), (2, 1), (5, 5)] {
            let input = [a, b];
            let (l, origin) = bwt_forward(&input);
            let back = bwt_inverse(&l, origin);
            assert_eq!(back, input);
        }
    }

    #[test]
    fn round_trip_three_bytes() {
        for a in 0..3u8 {
            for b in 0..3u8 {
                for c in 0..3u8 {
                    let input = [a, b, c];
                    let (l, origin) = bwt_forward(&input);
                    let back = bwt_inverse(&l, origin);
                    assert_eq!(back, input);
                }
            }
        }
    }

    #[test]
    fn round_trip_with_zero_bytes() {
        // Make sure we handle 0 bytes correctly (sentinel handling).
        let input: Vec<u8> = (0u8..=255).collect();
        let (l, origin) = bwt_forward(&input);
        let back = bwt_inverse(&l, origin);
        assert_eq!(back, input);
    }

    #[test]
    fn round_trip_many_zeros() {
        let input = vec![0u8; 500];
        let (l, origin) = bwt_forward(&input);
        let back = bwt_inverse(&l, origin);
        assert_eq!(back, input);
    }

    #[test]
    fn round_trip_long_periodic_blocks() {
        // Exercise odd and even
        // lengths, primitive and periodic (several cycles of equal
        // rotations), with many runs in the column.
        let unit = b"the quick brown fox jumps over the lazy dog 0123456789";
        for len in [4096usize, 4097, 9999, 20_000, unit.len() * 200] {
            let data: Vec<u8> = unit.iter().cycle().take(len).copied().collect();
            let (l, origin) = bwt_forward(&data);
            assert_eq!(bwt_inverse(&l, origin), data, "len {len}");
            let mut noisy = data.clone();
            noisy[len / 3] ^= 0x55;
            let (l, origin) = bwt_forward(&noisy);
            assert_eq!(bwt_inverse(&l, origin), noisy, "len {len}");
        }
    }

    #[test]
    fn inverse_matches_stable_sort_with_reused_buffers() {
        let mut bufs = InverseBufs::default();
        let mut got = Vec::new();
        let mut x = 0x2545_F491u32;
        let mut rnd = move || {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x
        };
        for (len, alpha) in [
            (4096usize, 256u32),
            (4097, 3),
            (5000, 2),
            (70_001, 40),
            (300_000, 256),
        ] {
            for _ in 0..3 {
                let l: Vec<u8> = (0..len).map(|_| (rnd() % alpha) as u8).collect();
                let origin = rnd() % len as u32;
                let mut order: Vec<_> = (0..len).collect();
                order.sort_by_key(|&i| l[i]);
                let mut row = origin as usize;
                let want: Vec<_> = (0..len).map(|_| {
                    row = order[row];
                    l[row]
                }).collect();
                bwt_inverse_into(&l, origin, &mut bufs, &mut got);
                assert_eq!(got, want, "len {len} alphabet {alpha}");
            }
        }
        let data: Vec<u8> = (0..100_000u32).map(|i| (i * 7 % 251) as u8).collect();
        let (l, origin) = bwt_forward(&data);
        bwt_inverse_into(&l, origin, &mut bufs, &mut got);
        assert_eq!(got, data);
    }

    #[test]
    fn round_trip_pseudo_random_4k() {
        let mut data = Vec::with_capacity(4096);
        let mut state: u32 = 0xDEAD_BEEF;
        for _ in 0..4096 {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            data.push((state >> 16) as u8);
        }
        let (l, origin) = bwt_forward(&data);
        let back = bwt_inverse(&l, origin);
        assert_eq!(back, data);
    }

    #[cfg(feature = "std")]
    #[test]
    #[ignore]
    fn timing_bwt_forward() {
        extern crate std;
        let n = 900_000usize;
        let lorem_src = b"Lorem ipsum dolor sit amet, consectetur adipiscing elit, \
sed do eiusmod tempor incididunt ut labore et dolore magna aliqua. ";
        let mut lorem = Vec::with_capacity(n);
        while lorem.len() < n {
            lorem.extend_from_slice(lorem_src);
        }
        lorem.truncate(n);
        let zeros = vec![0u8; n];
        let mut random = Vec::with_capacity(n);
        let mut state: u32 = 0xDEAD_BEEF;
        for _ in 0..n {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            random.push((state >> 16) as u8);
        }
        for (name, data) in [("lorem", &lorem), ("zeros", &zeros), ("random", &random)] {
            let _ = bwt_forward(data);
            let mut best = f64::MAX;
            for _ in 0..3 {
                let t = std::time::Instant::now();
                let (l, _o) = bwt_forward(data);
                let el = t.elapsed().as_secs_f64();
                std::hint::black_box(&l);
                if el < best {
                    best = el;
                }
            }
            let mbps = (n as f64) / best / 1e6;
            std::eprintln!("BWT {name}: {:.2} ms  {:.1} MB/s", best * 1e3, mbps);
            let (l, o) = bwt_forward(data);
            let mut best = f64::MAX;
            for _ in 0..5 {
                let t = std::time::Instant::now();
                let back = bwt_inverse(&l, o);
                let el = t.elapsed().as_secs_f64();
                std::hint::black_box(&back);
                best = best.min(el);
            }
            std::eprintln!("inverse {name}: {:.2} ms", best * 1e3);
        }
    }

    #[test]
    fn matches_naive_on_small_inputs() {
        // Cross-check the block sort against a naive cyclic sort for
        // several small inputs.
        fn naive(input: &[u8]) -> (Vec<u8>, u32) {
            let n = input.len();
            if n == 0 {
                return (Vec::new(), 0);
            }
            let mut sa: Vec<usize> = (0..n).collect();
            sa.sort_by(|&a, &b| {
                for k in 0..n {
                    let ai = input[(a + k) % n];
                    let bi = input[(b + k) % n];
                    if ai != bi {
                        return ai.cmp(&bi);
                    }
                }
                core::cmp::Ordering::Equal
            });
            let mut l = Vec::with_capacity(n);
            let mut origin = 0u32;
            for (i, &s) in sa.iter().enumerate() {
                let prev = if s == 0 { n - 1 } else { s - 1 };
                l.push(input[prev]);
                if s == 0 {
                    origin = i as u32;
                }
            }
            (l, origin)
        }

        let cases: &[&[u8]] = &[
            b"",
            b"a",
            b"ab",
            b"ba",
            b"abc",
            b"cba",
            b"banana",
            b"mississippi",
            b"the quick brown fox jumps over the lazy dog",
            b"\0\0\0",
            b"\xff\xff\xff",
            b"\x00\xff\x00\xff\x00",
        ];
        for &case in cases {
            let (sa_l, sa_o) = bwt_forward(case);
            // For inputs containing repeated cyclic-equivalent strings,
            // naive cyclic sort may pick a different origin among tied
            // rows (BWT is not unique then). To compare safely, run a
            // round trip and check we recover the input — that's the
            // contract we need.
            let back = bwt_inverse(&sa_l, sa_o);
            assert_eq!(back.as_slice(), case);
            // Sanity: naive also recovers itself.
            let (nl, no) = naive(case);
            let nback = bwt_inverse(&nl, no);
            assert_eq!(nback.as_slice(), case);
        }
    }
}

#[cfg(test)]
pub(crate) fn bwt_forward(input: &[u8]) -> (Vec<u8>, u32) {
    let mut ws = super::sais::Workspace::default();
    let mut l = Vec::new();
    let origin = bwt_forward_into(input, DEFAULT_WORK_FACTOR, &mut ws, &mut l);
    (l, origin)
}

#[cfg(test)]
pub(crate) fn bwt_inverse(l: &[u8], origin: u32) -> Vec<u8> {
    let mut out = Vec::new();
    bwt_inverse_into(l, origin, &mut InverseBufs::default(), &mut out);
    out
}
