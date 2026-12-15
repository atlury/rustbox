"""Generate a standalone test source in stdout. Only the temporary copy has observers."""
from pathlib import Path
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
anchor = f'include!("{path}");'
assert probe.count(anchor) == probe.count("fn main() {") == 1
print(probe.replace(anchor, code).replace("fn main() {", "fn run() {"))
print((here/"naming.rs").read_text())
print("fn main() { run(); report(); }")
