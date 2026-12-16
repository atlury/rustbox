"""Relate disassembler string pools to variant names and formatter buffer bounds."""
from itertools import accumulate
import json
import re
from abi import graph
from numeric import table_words
from chains import static_arrays
from values import bodies, check_lean, declarations, here, lookup


def validate(arch, files, out):
    patterns = (here/"Pools.mir.in").read_text().strip().split("\n\n")
    lean = (here/"Pools.lean.in").read_text()
    proofs = ["slice", "pair", "condition", "formatter", "emptyLine", "reserve"]
    arm, = (f for f in files if f.name.startswith("fARM64-"))
    x86, = (f for f in files if f.name.startswith("binbun_x86-"))
    types = declarations(out/(arch+".types"))[arm.stem]
    text = arm.read_text()
    data = {}
    slots = {v[0]: k for k, v in static_arrays(arm, text, data).items()}
    targets = {}
    for owner, prefix, n in (("Register", "REG", 344), ("Mnemonic", "MNEM", 1705), ("Condition", "COND", 16)):
        tags = lookup(types, owner)
        if len(tags) != n or any(row[1:] != [str(i), "unit"] for i, row in enumerate(tags)):
            raise ValueError(owner)
        aliases = {"None": "", "Invalid": "", "Cs": "hs", "Cc": "lo"}
        names = [aliases.get(v, v.removeprefix("Amx").lower()) for v, _, _ in tags]
        bounds = list(accumulate(map(len, names), initial=0))
        pool = prefix+"_TEXT"
        actual = bytes(data[pool]).decode("ascii")
        if not re.fullmatch("[a-z0-9]+", actual) or bounds[-1] >= 65536:
            raise ValueError(pool)
        fixed = owner == "Condition"
        off = prefix+"_OFFS"
        offsets = list(range(0, 33, 2)) if fixed else data[off]
        lean += (f'\ntheorem {pool} : "{actual}" = {json.dumps("".join(names))} ∧ '
                 f'({offsets} : List Nat) = {bounds} := by exact ⟨rfl, rfl⟩\n#print axioms {pool}\n')
        proofs.append(pool)
        for ctfe in (False, True):
            body = patterns[(4 if fixed else 2)+ctfe].replace("@TEXT@", slots[pool])
            if not fixed:
                body = body.replace("@N@", str(n+1)).replace("@OFFS@", slots[off])
            targets[arm, f"fn {owner.lower()}_name(_1: {owner}) -> &str {{", ctfe] = pool, body

    line = "fn format::<impl at engines/binbun-x86/src/decode/format.rs:86:1: 86:10>::"
    fmt = "fn format::<impl at engines/farm64/src/format.rs:19:1: 19:18>::"
    for ctfe in (False, True):
        targets[arm, "fn slice_pool(_1: &str, _2: u16, _3: u16) -> &str {", ctfe] = None, patterns[ctfe]
        targets[arm, fmt+"new() -> GnuFormatter {", ctfe] = "formatter", (
            "_0 = GnuFormatter; return;" if ctfe else "return;")
        targets[x86, line+"new() -> Line {", ctfe] = "emptyLine", (
            "_1 = [const 0_u8; 128]; _0 = Line { bytes: move _1, len: const 0_usize }; return;")
    reserve = line+"reserve(_1: &mut Line, _2: usize) -> Result<&mut [u8], core::fmt::Error> {"
    targets[x86, reserve, False] = "reserve", patterns[6]
    hits = {}
    for path, source, layout in (
        (arm, text, r"pub struct GnuFormatter;"),
        (x86, x86.read_text(), r"struct Line \{\s*bytes: \[u8; LINE\],\s*len: usize,\s*\}\s*const LINE: usize = 128;"),
    ):
        expanded = (path.parent.parent/"declarations"/(path.stem+".rs")).read_text()
        if len(re.findall(layout, expanded)) != 1:
            raise ValueError(path)
        for pos, sig, body in bodies(source):
            key = path, sig, source.endswith("// MIR FOR CTFE\n", 0, pos)
            if key not in targets:
                continue
            claim, expected = targets[key]
            if graph(body) != expected:
                raise ValueError(key)
            if claim:  # slice_pool already has two call-order certificates.
                hits[path.name, source.count("\n", 0, pos)+1, sig] = "pools", claim
            targets[key] = None, None
    if any(body for _, body in targets.values()):
        raise ValueError("missing pool or formatter graph")
    dest = out/(arch+"-pools.lean")
    dest.write_text(lean)
    check_lean(dest, proofs)
    print(arch, len(hits), "formatter bodies and 2065 names")
    hits.update(system_registers(arch, arm, text, out))
    return hits


def system_registers(arch, arm, text, out):
    # Preserve the previous 58-key directory independently of the new packing.
    expected = """8858:trcstallctlr 8881:trcrsctlr16 88f8:trcrsctlr15 8950:trcacvr5 8980:trccidcvr0
c000:midr_el1 c005:mpidr_el1 c080:sctlr_el1 c082:cpacr_el1 c100:ttbr0_el1
c101:ttbr1_el1 c102:tcr_el1 c109:apiakeyhi_el1 c200:spsr_el1 c201:elr_el1
c208:sp_el0 c210:spsel c212:currentel c213:pan c214:uao
c290:esr_el1 c300:far_el1 c4f2:pmintenclr_el1 c510:mair_el1 c518:amair_el1
c600:vbar_el1 c609:disr_el1 c681:contextidr_el1 c684:tpidr_el1 da10:nzcv
da11:daif da15:dit da16:ssbs da17:tco da20:fpcr
da21:fpsr dce3:pmovsclr_el0 de82:tpidr_el0 de83:tpidrro_el0 df00:cntfrq_el0
df01:cntpct_el0 df02:cntvct_el0 df47:pmevcntr7_el0 df4c:pmevcntr12_el0 df58:pmevcntr24_el0
df68:pmevtyper8_el0 e200:spsr_el2 e201:elr_el2 e208:sp_el1 e641:ich_ap0r1_el2
e682:tpidr_el2 ea00:spsr_el12 ea01:elr_el12 f200:spsr_el3 f201:elr_el3
f208:sp_el2 f667:icc_igrpen1_el3 f682:tpidr_el3""".split()
    (slot, target, raw), = set(re.findall(
        r"^(alloc\d+) \(static: TABLE, size: 16, align: 8\) \{\n"
        r" +╾─+(alloc\d+)<imm>─+╼ ([0-9a-f ]+)│ [^\n]*\n\}", text, re.M))
    data, words = table_words(text, r"TABLE::\{nested#0\}", 232, 2)
    pool, = re.findall(r'^const NAMES: &str = const "([a-z0-9_]+)";', text, re.M)
    if target != data or bytes.fromhex(raw) != (58).to_bytes(8, "little"):
        raise ValueError(slot)
    start, actual = 0, []
    for key, end in zip(words[::2], words[1::2]):
        if not start < end <= len(pool):
            raise ValueError((start, end))
        actual.append(f"{key:04x}:{pool[start:end]}")
        start = end
    if start != len(pool) or len(actual) != 58 or words[::2] != sorted(set(words[::2])):
        raise ValueError(data)
    lean = (here/"SysReg.lean.in").read_text()
    dest = out/(arch+"-sysreg.lean")
    dest.write_text(lean + f'\ntheorem directory : "{",".join(actual)}" = "{",".join(expected)}" := rfl\n'
                    '#print axioms directory\n')
    check_lean(dest, ["decimal", "renderGeneric", "lookupBounds", "send", "buffer", "directory"])
    patterns = (here/"SysReg.mir.in").read_text().replace("@table@", slot).strip().split("\n\n")
    claims = ("directory", None, "renderGeneric", "send", "buffer")
    targets = {sig: (body, claim) for p, claim in zip(patterns, claims) for sig, body in [p.split("\n", 1)]}
    hits = {}
    for pos, sig, body in bodies(text):
        if sig in targets:
            expected_body, claim = targets[sig]
            if graph(body) != expected_body or text.endswith("// MIR FOR CTFE\n", 0, pos):
                raise ValueError(sig)
            targets[sig] = None, None
            if claim:  # values.py checks the key projection separately.
                hits[arm.name, text.count("\n", 0, pos)+1, sig] = "sysreg", claim
    if len(hits) != 4 or len(patterns) != len(claims) or any(b for b,_ in targets.values()):
        raise ValueError("missing system-register graph")
    return hits
