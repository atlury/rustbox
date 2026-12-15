"""Generate a standalone test source in stdout. Only the temporary copy has observers."""
from pathlib import Path
import sys
here = Path(__file__).resolve().parent
path = "../../engines/compcol/src/bwt/sais.rs"
code = (here/path).read_text()
probe = (here/"rotation_order.rs").read_text()
for before, observation in [
    ("    sa[n1..].fill(EMPTY);", "    let (reduced, ordered) = oracle(t, &sa[..n1]);"),
    ("        if (names as usize) < n1 {", """        assert_eq!(s1, reduced, "packed names");
        assert_eq!(names, reduced.iter().max().map_or(0, |&i| i+1));"""),
    ("    stage3(t, sa, n1, counts, bkt, false);", '    assert_eq!(&sa[..n1], ordered, "expanded positions");'),
]:
    assert code.count(before) == 1
    code = code.replace(before, observation+"\n"+before)
# Pass the stage to the test observer, leaving the slot updates intact.
for call, first in [("induce(t, sa, counts, bkt, false", "true"),
                    ("induce(t, sa, counts, bkt, flat", "false"),
                    ("induce_flat(t, sa, counts, bkt", "first")]:
    assert code.count(call+");") == 1
    code = code.replace(call+");", call+", "+first+");")
for name, mode in [("induce", "false"), ("induce_flat", "true")]:
    start = code.index("fn "+name+"<")
    end = code.index("\n}", start)
    body = code[start:end]
    body = body.replace(") {", ", first: bool) {", 1)
    # Capture the seed and every active store before any cursor moves.
    head, loops = body.split("    for i in 0..n {")
    seed = "    b += 1;" if mode == "false" else "    bkt[c] += 1;"
    assert head.count(seed) == 1
    head = head.replace(seed, "    let mut writes = vec![(n, n, b, sa[b])];\n"+seed)
    if mode == "false":
        assert loops.count("            };") == 2
        loops = loops.replace("            };", "            };\n            writes.push((i, p as usize, b, sa[b]));")
    else:
        assert loops.count("        sa[at] = v;") == 2
        loops = loops.replace("        sa[at] = v;", "        sa[at] = v;\n        if ok { writes.push((i, p as usize, at, sa[at])); }")
    body = head+"    for i in 0..n {"+loops
    pivot = "    bucket_ends(counts, bkt);"
    assert body.count(pivot) == 1
    body = body.replace(pivot, "    let front = sa.to_vec();\n"+pivot)
    code = code[:start]+body+f"\n    scans(t, &front, sa, first, {mode}, &writes);"+code[end:]
if sys.argv[1:] == ["--trace"]:
    code = code.replace("    bucket_starts(counts, bkt);",
                        "    let raw = sa.to_vec();\n    bucket_starts(counts, bkt);")
    code = code.replace("    scans(t, &front,",
                        '    println!("LIVE {:?} {:?} {:?} {:?}", t.iter().map(|x|x.ix()).collect::<Vec<_>>(),raw,front,sa);\n    scans(t, &front,')
anchor = f'include!("{path}");'
assert probe.count(anchor) == probe.count("fn main() {") == 1
print(probe.replace(anchor, code).replace("fn main() {", "fn run() {"))
print((here/"naming.rs").read_text())
print((here/"induction.rs").read_text())
if sys.argv[1:] == ["--trace"]:
    print("""fn main() {
    let mut sc=Scratch::default();
    for block in [b"10210212", b"21121122", b"20202020", b"22222222"] {
       let t=block.map(|c| c-b'0');
       check_suffixes(&t, 3, &mut sc);
    }
}""")
else:
    print('fn main() { run(); report(); report_scans(); }')
