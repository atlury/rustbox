"""Check AArch64 operand capacity along MIR paths and local formatter properties."""
import re
from pathlib import Path
from flow import edges
from graph_group import certify
from values import bodies, instructions, check_lean

here = Path(__file__).parent
# Upper bounds for calls with the mutable instruction as an argument.
# The first flag means a bound independent of the previous count.
effects = {
    "Instruction::set": (True, 0), "Instruction::set_alias": (False, 0),
    "Instruction::push_operand": (False, 1), "push_barrier_option": (False, 1),
    "set_generic_hint": (True, 1), "set_pauth_hint": (True, 0),
    "decode_gcs_sys": (False, 1), "decode_apple": (True, 5), "decode_sme": (True, 5),
}
capacity = ("decode_msr_imm decode_hint decode_barrier push_barrier_option decode_sys decode_gcs_sys "
            "decode_sysp emit_sbfm_alias emit_ubfm_alias decode_dp_1source_basic decode_dp_1source_pauth "
            "decode_excl_single decode_excl_pair decode_casp decode_lsui_excl_single three_same_logical "
            "int_two_reg_misc fp_misc_widenarrow decode_smov decode_umov build build_alu push_pattern_mul "
            "emit_pred_logical decode_reserved").split()


def project(name, sig, body):
    param, = re.findall(r"(_\d+): &mut Instruction", sig)
    use = re.compile(r"\b"+param+r"\b")
    graph = []
    for block in instructions(body):
        reset, added = False, 0
        refs = [op for op in block if use.search(op)]
        if refs:
            op, = refs
            match = re.fullmatch(r"_\d+ = ([\w:]+)\((.*)\) -> \[return: bb\d+, unwind unreachable\];", op)
            if not match or block[-1] != op or len(use.findall(op)) != 1 or not re.search(
                    r"(?:^|, )(?:move|copy) "+param+r"(?:, |$)", match[2]):
                raise ValueError(op)
            reset, added = effects[match[1]]
        graph.append((reset, added, edges(block)))
    initial = {"push_barrier_option": 4, "push_pattern_mul": 3}.get(name, 0)
    caps = [-1]*len(graph)
    todo = [(0, initial)]
    while todo:
        i, n = todo.pop()
        if caps[i] < n:
            caps[i] = n
            reset, added, successors = graph[i]
            todo.extend((j, min(6, (0 if reset else n)+added)) for j in successors)
    rows = ",".join(f"⟨{max(0,n)},{str(reset).lower()},{added},{targets}⟩"
                    for n, (reset, added, targets) in zip(caps, graph))
    return f"theorem slots_{name} : safe #[{rows}] {initial} := verified (by decide +kernel)\n"


def slots(arch, files, out):
    path, = [p for p in files if p.name.startswith("fARM64-")]
    text = path.read_text()
    pending, hits, proofs = set(capacity), {}, []
    source = (here/"ArmCapacity.lean.in").read_text()
    for pos, sig, body in bodies(text):
        name = sig.split("(")[0][3:]
        if name in ("build", "emit_mopa", "decode_mop4", "decode_addha_addva"):
            blocks = instructions(body)
            arg, = re.findall(r"(_\d+): &mut Instruction", sig)
            site, = [b[-1] for b in blocks if " = za_tile(" in b[-1]]
            result, target = re.fullmatch(r"(_\d+) = za_tile\(.+\) -> \[return: bb(\d+), unwind unreachable\];", site).groups()
            push, = blocks[int(target)]
            if not push.endswith("unwind unreachable];") or f" = Instruction::push_operand(copy {arg}, move {result}) -> " not in push:
                raise ValueError(push)
        if name in pending:
            pending.remove(name)
            source += project(name, sig, body)
            proofs.append("slots_"+name)
            hits[path.name, text.count("\n", 0, pos)+1, sig] = "armoutput", proofs[-1]
    if pending:
        raise ValueError(pending)
    dest = out/(arch+"-armcapacity.lean")
    dest.write_text(source + "".join(f"#print axioms {n}\n" for n in proofs) + "end Checked\n")
    check_lean(dest, proofs)
    print(arch, len(hits), "operand capacity contracts")
    return hits


def validate(arch, files, out):
    names = ("packTile memExt crypto formLookup mul aluLookup zaIndex tile mopa mop4s mop4d code decodeInto "
             "formatInsn formatOperand zaMask zaCollect hexDigits decDigits floatDigits sysLookup").split()
    scope = {"SME2_ALU_FORMS", "SME2_FORMS", "SYS_INS_RAW", "decode_into"}
    return slots(arch, files, out) | certify(arch, out, files, "armoutput", "ArmOutput", "ArmOutputConstants",
                                             ("fARM64",), 4, names, scope=scope)
