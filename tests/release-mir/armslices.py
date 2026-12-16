"""Check bit/bit-field calls in the AArch64 decoder against inclusive ranges."""
from pathlib import Path
import re
from flow import edges
from values import bodies, check_lean, instructions

here = Path(__file__).parent
operand = r"(?:const \d+_u32|(?:move|copy) _\d+)"
call = re.compile(r"_(\d+) = (bits?)\((?:move|copy) _(\d+), ("+operand+r")(?:, ("+operand+r"))?\)"
                  r" -> \[return: bb(\d+), unwind unreachable\];")


def alternatives(blocks, pc, shift, width):
    """Follow paired scalar definitions back through every predecessor.
    Keep shared local choices correlated and reject cycles or unknown writes.
    """
    def atom(arg):
        return int(arg[6:-4]) if arg.startswith("const ") else arg.split()[1]

    def subst(x, dst, val):
        if isinstance(x, tuple):
            op, a, b = x
            a, b = subst(a, dst, val), subst(b, dst, val)
            if isinstance(a, int) and isinstance(b, int):
                n = a+b if op == "Add" else a-b
                if not 0 <= n < 2**32:
                    raise ValueError(x)
                return n
            return op, a, b
        return val if x == dst else x

    def uses(expr, local):
        if isinstance(expr, tuple):
            return uses(expr[1], local) or uses(expr[2], local)
        return expr == local

    def walk(current, pair, seen):
        if current in seen:
            raise ValueError("cyclic field definition")
        for line in reversed(blocks[current]):
            dst, _, rhs = line.partition(" = ")
            if not any(uses(expr, dst) for expr in pair):
                continue
            if dst in borrowed:
                raise ValueError(("address taken", dst))
            if re.fullmatch(operand+";", rhs):
                val = atom(rhs[:-1])
            elif m := re.fullmatch(r"(Add|Sub)\(("+operand+"), ("+operand+r")\);", rhs):
                val = m[1], atom(m[2]), atom(m[3])
            else:
                raise ValueError(line)
            pair = tuple(subst(x, dst, val) for x in pair)
            if all(isinstance(x, int) for x in pair):
                return {pair}
        if not preds[current] or current == 0:
            raise ValueError(pair)
        return set().union(*(walk(p, pair, seen | {current}) for p in preds[current]))

    pair = atom(shift), atom(width)
    if all(isinstance(x, int) for x in pair):
        return [pair]
    borrowed = set(re.findall(r"&(?:raw )?(?:(?:mut|const) )?(_\d+)\b", "\n".join(map(" ".join, blocks))))
    preds = [[] for _ in blocks]
    for index, block in enumerate(blocks):
        for target in edges(block):
            preds[target].append(index)
    return sorted(walk(pc, pair, set()))


def sites(body):
    blocks = instructions(body)
    for pc, block in enumerate(blocks):
        if not re.search(r" = bits?\(", block[-1]):
            continue
        m = call.fullmatch(block[-1])
        if not m or (m[2] == "bits") != bool(m[5]):
            raise ValueError(block[-1])
        dest, op, src, start, count, ret = m.groups()
        for lo, width in alternatives(blocks, pc, start, count or "const 1_u32"):
            yield f"{pc}.{dest}.{src}.{ret}.{op}", lo, width


def validate(arch, files, out):
    path, = [p for p in files if p.name.startswith("fARM64-")]
    text = path.read_text()
    pending = {}
    for row in (here/"ArmSlices.in").read_text().splitlines():
        name, *expected = row.split()
        if name in pending or not expected:
            raise ValueError(row)
        pending[name] = expected
    proofs, hits = [], {}
    source = (here/"bit_fields.lean.in").read_text() + (here/"ArmSlices.lean.in").read_text()
    for pos, sig, body in bodies(text):
        name = sig[3:].split("(")[0]
        if name not in pending:
            continue
        fields = []
        actual, expected = list(sites(body)), pending.pop(name)
        if len(actual) != len(expected):
            raise ValueError(name)
        for (key, shift, width), spec in zip(actual, expected):
            site, high, low = spec.split(":")
            if key != site:
                raise ValueError((name, key, site))
            fields.append(f"⟨{shift},{width},{int(high)},{int(low)}⟩")
        theorem = "slices_" + name.replace("::", "_")
        source += (f"theorem {theorem} : ∀ f ∈ ([{','.join(fields)}] : List Slice), f.spec :="
                   " slices _ (by decide)\n")
        hits[path.name, text.count("\n", 0, pos)+1, sig] = "armslices", theorem
        proofs.append(theorem)
    if pending or len(hits) != 121:
        raise ValueError("incomplete AArch64 field inventory")
    dest = out/(arch+"-armslices.lean")
    dest.write_text(source + "".join(f"#print axioms {n}\n" for n in proofs) + "end Checked\n")
    check_lean(dest, proofs)
    print(arch, len(hits), "decoder field contracts")
    return hits
