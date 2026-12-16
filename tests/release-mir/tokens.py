"""Check the A64 keyword index with the target compiler and the consumers with Lean."""
from itertools import accumulate
import json
import re
import subprocess
from abi import graph
from values import bodies, check_lean, declarations, here, lookup, root


def keywords(arch, text, out):
    source = root/"engines/farm64/src/sysop.rs"
    literals = source.read_text().split("keywords! {")[1]
    names = re.findall('"([a-z0-9_]*)"', literals)
    if len(set(names)) != len(names) or len(names) != 374 or names[0] or max(map(len,names)) != 15:
        raise ValueError("keyword domain")
    pool, = re.findall(r'^const TEXT: &str = const "([a-z0-9_]+)";', text, re.M)
    if pool != "".join(names) or len(pool) != 2643:
        raise ValueError("keyword data")
    # Validate computed constants without executing any target code.
    index = sorted(range(len(names)), key=names.__getitem__)
    ends = list(accumulate(map(len,names), initial=0))
    path = out/(arch+"_tokens.rs")
    path.write_text(f'''#![no_std]
#![forbid(unsafe_code)]
#![allow(dead_code)]
include!({json.dumps(str(source))});
const _: () = {{
    let sorted = {index};
    let ends = {ends};
    let mut i = 0;
    while i < sorted.len() {{
        assert!(INDEX[i] == sorted[i]);
        assert!(OFFSETS[i] == ends[i]);
        i += 1;
    }}
    assert!(OFFSETS[i] == ends[i]);
}};
''')
    subprocess.run(["rustc", "-O", "--target", arch+"-unknown-linux-musl", "--crate-type=lib",
                    "--edition=2021", "--emit=metadata", "-o", str(path.with_suffix(".rmeta")), str(path)], check=True)
    init, = re.findall(r"^const sysop::<impl at [^>]+>::EMPTY: SysToken = \{\n(.*?)^}", text, re.M|re.S)
    if graph(init) != "_0 = SysToken(const 0_u16); return;":
        raise ValueError("empty token")
    for i, word in enumerate("uao spsel ssbs dit tco daifset daifclr allint".split()):
        init, = re.findall(r"^pstate_field_op::\{constant#"+str(i)+r"\}: Operand = \{\n(.*?)^}", text, re.M|re.S)
        expected = (f'_3 = const "{word}"; _2 = &(*_3); ConstEvalCounter; '
                    '_1 = SysToken::of(move _2) -> [return: bb1, unwind: bb2];\n'
                    '_0 = Operand::SysOp(move _1); return;\nresume;')
        if word not in names or graph(init.replace("bb2 (cleanup)", "bb2")) != expected:
            raise ValueError(word)


def validate(arch, files, out):
    path, = [f for f in files if f.name.startswith("fARM64-")]
    text = path.read_text()
    types = declarations(out/(arch+".types"))[path.stem]
    if types["sysop::SysToken"] != [["tuple 0"]] or types["tables::sysins::RawEntry"] != [
            ["named op1 crn crm op2 read mnem packed"]]:
        raise ValueError("token layout")
    tags = lookup(types, "VectorArrangement")
    if len(tags) != 18 or any(row[1:] != [str(i),"unit"] for i,row in enumerate(tags)):
        raise ValueError("arrangements")
    full, short = [], []
    for v, _, _ in tags:
        spelling = "" if v == "None" else "."+v[1:].lower()
        full.append(spelling)
        short.append(spelling if v in ("None","V4B","V2B","V2H") else "."+v[-1].lower())
    keywords(arch, text, out)
    patterns = (here/"Tokens.mir.in").read_text().strip().split("\n\n")
    claims = [None, "compareBytes", "find", "tokenRange", "flags", "pstate", "spelling"]
    if len(patterns) != 2*len(claims):
        raise ValueError("graph count")
    pending, hits = {}, {}
    for i, pattern in enumerate(patterns):
        sig, body = pattern.split("\n", 1)
        pending[sig, bool(i%2)] = claims[i//2], body
    for pos, sig, body in bodies(text):
        key = sig, text.endswith("// MIR FOR CTFE\n", 0, pos)
        if key not in pending:
            continue
        claim, expected = pending[key]
        if graph(body) != expected:
            raise ValueError(key)
        pending[key] = None, None
        if claim:  # element_bits already has a trace certificate.
            hits[path.name,text.count("\n",0,pos)+1,sig] = "tokens", claim
    if len(hits) != 12 or any(body for _,body in pending.values()):
        raise ValueError("missing token graph")
    lean = (here/"Tokens.lean.in").read_text()
    dest = out/(arch+"-tokens.lean")
    dest.write_text(lean.replace("@FULL@", json.dumps(full)).replace("@SHORT@", json.dumps(short)))
    check_lean(dest, ["compareBytes", "nextByte", "interval", "find", "flags", "tokenRange", "pstate", "spelling"])
    print(arch, len(hits), "A64 token and suffix bodies")
    return hits
