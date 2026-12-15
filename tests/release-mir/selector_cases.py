"""Insert independent checks in a temporary copy of the real bzip2 optimizer."""
import sys
from pathlib import Path

root = Path("engines/compcol/src").resolve()
source = (root / "bzip2/encoder.rs").read_text()
source = source[source.index("fn pick_num_tables("):source.index("impl Default for Encoder {")]
out = Path(sys.argv[1])
out.mkdir(exist_ok=True)


def replace(text, old, new):
    if text.count(old) != 1:
        raise ValueError(old)
    return text.replace(old, new)


source = replace(source, "fn optimize_tables(",
                 "fn optimize_tables(seeds: &mut &[u8], groups: &mut usize, ties: &mut usize,")
point = "    let mut selectors ="
source = replace(source, point, """
    for row in &tables {
        assert_eq!(&seeds[..alpha_size], row.as_slice(), "seed row");
        *seeds = &seeds[alpha_size..];
    }
""" + point)
point = "        for (t, f) in freq.chunks_exact(alpha_size).enumerate() {"
source = replace(source, point, """
        let mut hist = vec![0u32; alpha_size*num_tables];
        for (i, g) in symbols.chunks(50).enumerate() {
            let cost: Vec<u32> = tables.iter().map(|t|
                g.iter().map(|&s| u32::from(t[s as usize])).sum()).collect();
            let least = cost.iter().min().unwrap();
            let j = cost.iter().position(|s| s == least).unwrap();
            assert_eq!(selectors[i] as usize, j);
            if cost.iter().filter(|&c| c == least).count() > 1 { *ties += 1; }
            for &s in g { hist[j*alpha_size+s as usize] += 1; }
            *groups += 1;
        }
        assert_eq!(freq, hist);
""" + point)

probe = f'''#![allow(dead_code)]
#![forbid(unsafe_code)]
#[path="{root}/error.rs"] mod error;
#[path="{root}/bzip2/huffman.rs"] mod huffman;
use huffman::build_canonical_lengths;
''' + source + """
fn main() {
    let mut seeds = include_bytes!(env!("SEEDS")).as_slice();
    let (mut count, mut groups, mut ties) = (0, 0, 0);
    for a in 3usize..=258 {
        for n in [1usize,49,50,51,199,200,599,600,1199,1200,2399,2400,2401,900001] {
            if n > 2401 && ![3,258].contains(&a) { continue }
            let mut x = a as u32;
            let mut data: Vec<_> = (1..n).map(|_| {
                x = x.wrapping_mul(1664525).wrapping_add(1013904223);
                ((x>>8) as usize % (a-1)) as u16
            }).collect();
            data.push((a-1) as u16);
            let k = pick_num_tables(n);
            let before = groups;
            let (tables, sel) = optimize_tables(&mut seeds, &mut groups, &mut ties, &data, a, k, n.div_ceil(50));
            assert_eq!(groups-before, 4*n.div_ceil(50));
            assert_eq!(tables.len(), k);
            assert_eq!(sel.len(), n.div_ceil(50));
            count += 1;
        }
    }
    assert!(seeds.is_empty());
    println!("SELECT_PASS {count} blocks {groups} groups {ties} ties");
}
"""
(out / "probe.rs").write_text(probe)
(out / "tie.rs").write_text(replace(probe, "(c as u16) < best_cost", "(c as u16) <= best_cost"))
(out / "split.rs").write_text(replace(probe, "% 2 == 1", "% 2 == 0"))
