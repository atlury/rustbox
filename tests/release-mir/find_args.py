"""Check find's missing operand branch and formatted predicate diagnostics."""
import ast
import re
from pathlib import Path
from abi import capture, graph
from values import bodies, check_lean
from display import theorem

base = Path(__file__).with_name("Find.mir.in")
rules = dict(s.split("\n", 1) for s in base.read_text().strip().split("\n\n"))


def shift(row):
    # One more MIR argument or the temporary for dereferencing the program vector.
    return re.sub(r"\b_(\d+)\b", lambda m: m[0] if int(m[1]) <= 1 else "_"+str(int(m[1])+1), row)


rules["errno"] = shift(rules["owned"])
rules["depth"] = (shift(rules["pair"]).replace(
    "_16 = no_retag copy (_1.0: &[u8]); ", rules["owned"].splitlines()[0].replace("_13", "_16")+"\n")
    .replace("find_err(move _16,", "find_err(move _2,"))
missing = "`{}': No such file or directory"
sites = {
    317: ("errno", "{}: cannot open for writing"),
    479: ("pair", "non-numeric argument to {}: {}"),
    492: ("slice", "Invalid argument `{}' to -size"),
    514: ("slice", "invalid mode `{}'"),
    1016: ("owned", "Unknown regular expression type {}; valid types are findutils-default, awk, egrep, "
           "ed, emacs, gnu-awk, grep, posix-awk, posix-basic, posix-egrep, posix-extended, posix-minimal-basic, sed."),
    1033: ("depth", "Expected a positive decimal integer argument to {}, but got {}"),
    1167: ("errno", missing), 1221: ("errno", missing), 1264: ("errno", missing),
    1254: ("owned", "I cannot figure out how to interpret `{}' as a date or time"),
    0: ("need", "missing argument to `{}'"),
}


def site(sig):
    if sig == "fn need_arg(_1: &[&[u8]], _2: &mut usize, _3: &[u8], _4: &[u8]) -> core::result::Result<&[u8], alloc::vec::Vec<u8>> {":
        return 0
    m = re.search(r"::\{closure#\d+\}\(_1: (&?)\{closure@applets/primitives/src/\.\./ports/findutils\.rs:"
                  r"(\d+):\d+: \2:\d+\}(, _2: i32)?\) -> alloc::vec::Vec<u8> \{$", sig)
    if m and int(m[2]) in sites:
        index = int(m[2])
        kind = sites[index][0]
        if bool(m[1]) != (kind == "slice") or bool(m[3]) != (kind == "errno"):
            raise ValueError(sig)
        return index


def claim(index, code):
    key, message = sites[index]
    match = re.search(r'const (b"(?:[^"\\]|\\.)*"), move', code)
    if not match:
        raise ValueError(index)
    literal = match[1]
    raw = ast.literal_eval(literal)
    template = rules[key].replace("@raw@", literal).replace("@size@", str(len(raw)))
    if capture(template, code) is None:
        raise ValueError(index)
    # Closure captures after the program name are converted in order.
    args = ["predicate", "argument"] if key in ("depth", "pair") else ["argument"]
    return theorem((message.split("{}"), args, False), (list(raw), args, False))


def validate(arch, files, out):
    hits, claims = {}, {}
    for path in files:
        if not path.name.startswith("rustbox_primitives-"):
            continue
        text = path.read_text()
        for pos, sig, body in bodies(text):
            index = site(sig)
            if index not in sites:
                continue
            if index in claims:
                raise ValueError(sig)
            claims[index] = claim(index, graph(body))
            hits[path.name, text.count("\n", 0, pos)+1, sig] = "find_args", f"diagnostic{index}"
    if claims.keys() != sites.keys():
        raise ValueError(claims.keys())
    dest = out/(arch+"-find-args.lean")
    with dest.open("w") as fp:
        print(base.with_name("display.lean.in").read_text(), file=fp)
        print(base.with_name("Find.lean.in").read_text(), file=fp)
        for idx, expr in claims.items():
            print(f"theorem diagnostic{idx} {expr}\n#print axioms diagnostic{idx}", file=fp)
    check_lean(dest, ["needArg"]+[f"diagnostic{i}" for i in claims])
    print(arch, len(hits), "find argument diagnostics")
    return hits
