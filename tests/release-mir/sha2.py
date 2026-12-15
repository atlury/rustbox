"""FIPS 180-4 sections 4.2 and 5.3. Check fixed-point roots without floating point."""
from collections import Counter
import re

from values import check_lean

# The first 80 primes end at 409. Trial divisors through 20 suffice.
primes = [p for p in range(2, 410) if all(p % d for d in range(2, p))]


def words(text, name, width, count):
    ty = f"[u{width}; {count}]"
    row, = re.findall(r"^const "+name+r": "+re.escape(ty)+r" = \{\s*let mut _0: "+
                      re.escape(ty)+r";\s*bb0: \{\s*_0 = \[([^\]]+)\];\s*return;\s*\}\s*\}$", text, re.M)
    xs = [int(x) for x in re.findall(r"const (\d+)_u"+str(width), row)]
    if len(xs) != count or row != ", ".join(f"const {x}_u{width}" for x in xs):
        raise ValueError(name)
    return xs


def validate(arch, files, out, candidates, hits):
    mir, = [f for f in files if f.name.startswith("rustbox_primitive_core-")]
    text = mir.read_text()
    required = {}
    proof = out / (arch+"-sha2.lean")
    names = ["sequence"]
    with proof.open("w") as lean, proof.with_suffix(".tsv").open("w") as rows:
        print("mir", "line", "trace", "state", sep="\t", file=rows)
        print("""import Std
namespace Checked
set_option maxRecDepth 8192
set_option maxHeartbeats 4000000
def root (degree bits p whole fraction : Nat) : Bool :=
  let base := 2 ^ bits
  let x := whole * base + fraction
  let target := p * base ^ degree
  fraction < base && x ^ degree ≤ target && target < (x + 1) ^ degree
def primeList := (List.range 410).filter fun p =>
  2 ≤ p && (List.range 19).all fun i => (i+2)^2 > p || p % (i+2) != 0""", file=lean)

        def prove(name, claim):
            print(f"theorem {name} : {claim} := by decide +kernel\n#print axioms {name}", file=lean)

        prove("sequence", f"primeList = {primes}")
        for size in (256, 512, 384, 224):
            core = "Sha256Core" if size <= 256 else "Sha512Core"
            name = f"H{size}"
            new = (core+"::new", ["$digest::"+name])
            required[f"new() -> Sha{size}"] = name, 2, ([new, (f"#record Sha{size} inner", ["%0"])], "%1")
            required[f"reset(_1: &mut Sha{size}) -> ()"] = name, 1, ([new, ("#store arg0.inner", ["%0"])], "()")
            if size in (256, 512):
                init = (f"#record {core} state buf len total_bytes", ["arg0", "%0", "0", "0"])
                spec = ([(f"#repeat {size//4}", ["0"]), init], "%1")
                required[f"new(_1: [u{size//8}; 8]) -> {core}"] = core, 2, spec
            for tag in ([name, f"K{size}"] if size in (256, 512) else [name]):
                degree = 2 if tag == name else 3
                bits = 32 if size <= 256 else 64
                n = 8 if degree == 2 else (64 if bits == 32 else 80)
                values = words(text, tag, bits, n)
                ps = primes[8:16] if size in (224, 384) else primes[:n]
                if size == 224:
                    # Section 5.3.2 supplies the eight words directly.
                    claim = f"({values} : List Nat) = [0xc1059ed8,0x367cd507,0x3070dd17,0xf70e5939,0xffc00b31,0x68581511,0x64f98fa7,0xbefa4fa4]"
                else:
                    whole = [max(i for i in range(1, 9) if i**degree <= p) for p in ps]
                    claim = (f"List.all (List.zip {ps} (List.zip {whole} {values})) "
                             f"(fun (p,w,v) => root {degree} {bits} p w v) = true")
                names.append(tag)
                prove(tag, claim)
        counts = Counter()
        for key, (_, trace) in hits.items():
            sig = key[2].rsplit(">::", 1)[-1].removesuffix(" {")
            if key[0] == mir.name and key[2].startswith("fn digest::") and sig in required:
                label, _, expected = required[sig]
                if candidates[key][0] != expected:
                    raise ValueError(key)
                counts[sig] += 1
                print(*key[:2], trace, label, sep="\t", file=rows)
        if counts != {sig: n for sig, (_, n, _) in required.items()}:
            raise ValueError(counts)
    check_lean(proof, names)
