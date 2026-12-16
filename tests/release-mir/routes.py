"""Compare the selected A64 handler and its operand sources against priority masks."""
from pathlib import Path
import re
from values import bodies, instructions, check_lean
from scalar import need


def route(graph, args, reset):
    seen, active, lets, memo = set(), set(), [], {}

    def bind(expr):
        var = f"r{len(lets)}"
        lets.append(f"let {var} := {expr}")
        return var

    def visit(i, env, called=False):
        need(i not in active, i)
        key = i, tuple(sorted(env.items())), called
        if key in memo:
            return memo[key]
        active.add(i)
        seen.add(i)
        env = env.copy()
        *ops, end = graph[i]
        for step in ops:
            if len(args) == 1:
                need(end == "goto -> bb6;" and graph[6] == ["return;"] and len(ops) == 1, step)
                if step == "_0 = Eq(move _3, const 1_u32);":
                    need(env["_3"] == (3, 1), step)
                    env["_0"] = '(bit 3 (done "") (done "true"))'
                else:
                    env["_0"] = {"_0 = const false;": '(done "")', "_0 = const true;": '(done "true")'}[step]
                continue
            m = re.fullmatch(r"(_\d+) = (Shr|BitAnd)\((?:copy|move) (_\d+), const (\d+)_(i32|u32)\);", step)
            need(m and not called, step)
            dst, op, src, x, ty = m.groups()
            start, mask = env[src]
            n = int(x)
            need(dst not in env and ty == ("i32" if op == "Shr" else "u32") and start < 32, step)
            if op == "Shr":
                need(n < 32, step)
                env[dst] = start+n, mask >> n
            else:
                env[dst] = start, mask & n
        if end == "return;":
            value = env["_0"] if len(args) == 1 else '(done "")'
        elif m := re.fullmatch(r"goto -> bb(\d+);", end):
            value = visit(int(m[1]), env, called)
        elif m := re.fullmatch(r"switchInt\((?:move|copy) (_\d+)\) -> \[(.+), otherwise: bb(\d+)\];", end):
            need(not called, end)
            start, mask = env[m[1]]
            value = visit(int(m[3]), env)
            for row in reversed(m[2].split(", ")):
                label, dest = map(int, row.split(": bb"))
                arm = visit(dest, env)
                if arm == value or label & ~mask:
                    continue
                for j in range(mask.bit_length()):
                    if mask >> j & 1:
                        children = (value, arm) if label >> j & 1 else (arm, value)
                        arm = f"(bit {start+j} {' '.join(children)})"
                value = bind(arm)
        else:
            m = re.fullmatch(r"(_\d+) = ([\w:]+)\((.*)\) -> \[return: bb(\d+), unwind unreachable\];", end)
            need(m and not called and m[1] not in env, end)
            dst, fn, raw, dest = m.groups()
            a = [re.fullmatch(r"(?:move|copy|const) (.+)", v)[1] for v in raw.split(", ")]
            if fn in ("bits", "bit", "is_mop4"):
                need(a[0] == "_1" and len(a) == {"bit": 2, "bits": 3, "is_mop4": 1}[fn], end)
                if fn == "is_mop4":
                    env[dst] = 32, 1
                else:
                    p, w = [int(re.fullmatch(r"(\d+)_u32", v)[1]) for v in a[1:]+(["1_u32"] if fn == "bit" else [])]
                    need(w > 0 and p+w <= 32, end)
                    env[dst] = p, (1 << w)-1
                value = visit(int(dest), env)
            else:
                def slot(v):
                    if v in ("true", "false"):
                        return v
                    if v in args:
                        return args[v]
                    p, mask = env[v]
                    need(p < 32 and mask and not mask & (mask+1), v)
                    return f"{p}:{mask.bit_length()}"
                need(visit(int(dest), env, True) == '(done "")', end)
                value = '(done "'+' '.join([fn, *map(slot, a)])+'")'
        active.remove(i)
        memo[key] = value
        return value

    if reset:
        need(graph[0] == ["_4 = Instruction::reset_invalid(copy _3, copy _1, copy _2) -> [return: bb1, unwind unreachable];"], graph[0])
        seen.add(0)
    expr = visit(int(reset), {**args, "_1": (0, 0xffffffff)})
    need(seen == set(range(len(graph))), seen)
    return "\n  ".join(lets + [expr])


def spec(rows):
    expr = '(done "")'
    for fields, call in reversed(rows):
        bits = {}
        for start, width, val in fields:
            need(0 <= val < 2**width and 0 <= start < start+width <= 33, fields)
            for i in range(width):
                need(start+i not in bits, fields)
                bits[start+i] = str(bool(val >> i & 1)).lower()
        tests = ", ".join(f"({i}, {bits[i]})" for i in sorted(bits, reverse=True))
        expr = f'(choose [{tests}] (done "{call}")\n  {expr})'
    return expr


def validate(arch, files, out):
    path, = [p for p in files if p.name.startswith("fARM64-")]
    text = path.read_text()
    dest = out/(arch+"-routes.lean")
    hits = {}
    with dest.open("w") as f:
        print(Path(__file__).with_name("Routes.lean.in").read_text(), file=f)
        for pos, sig, body in bodies(text):
            fn = sig[3:].split("(")[0]
            if fn not in masks:
                continue
            style, rows = masks[fn]
            args = {f"_{i}": v for i, v in enumerate(style, 1)}
            ty = dict(w="u32", p="u64", f="bool", o="&mut Instruction")
            signature = ", ".join(f"{k}: {ty[v]}" for k,v in args.items())
            ret = "bool" if style == "w" else "()"
            need(sig == f"fn {fn}({signature}) -> {ret} {{", sig)
            n = fn.replace("::", "_")
            actual = route(instructions(body), args, fn == "decode_into")
            print(f"def mir_{n} : Route :=\n  {actual}\ndef spec_{n} : Route :=\n  {spec(rows)}", file=f)
            print(f"theorem route_{n} (w : Nat → Bool) : run w mir_{n} = run w spec_{n} :=\n"
                  f"  route_sound w mir_{n} spec_{n} 34 (by decide +kernel)\n#print axioms route_{n}", file=f)
            hits[path.name, text.count("\n", 0, pos)+1, sig] = "arm_route", "route_"+n
        print("end Checked", file=f)
    proofs = [n for _, n in hits.values()]
    need(len(set(proofs)) == len(hits) == len(masks), proofs)
    check_lean(dest, ["choose_spec", *proofs])
    print(arch, len(hits), "A64 dispatch and operand decisions")
    return hits


# w = original word, p = IP, o = output, f = scalar flag. Pairs p:n
# are word slices. The third field of each selector triple is its value.
masks = {
    "decode_into": ("wpo", [([(25, 4, i)], name+" w p o") for i, name in enumerate([
        "decode_reserved", "", "decode_sve", "", "ldst::decode", "dp_reg::decode", "ldst::decode", "simd_fp::decode",
        "dp_imm::decode", "dp_imm::decode", "branch_sys::decode", "branch_sys::decode",
        "ldst::decode", "dp_reg::decode", "ldst::decode", "simd_fp::decode"]) if name]),
    "sve_fp::decode": ("wpo", [([(24, 8, i)], f"decode_{i:02x} w o") for i in (0x64, 0x65)]),
    "sve_int::decode": ("wpo", [([(24, 8, i)], f"decode_{i:02x} w o") for i in (4, 5, 0x24, 0x25, 0x44, 0x45)]),
    "sve_perm::decode": ("wpo", [([(24, 8, 5)], "decode_perm w o"), ([(24, 8, 37)], "decode_pred w o")]),
    "ldst_simd::decode": ("wo", [([(31, 1, 0), (24, 6, 12+i)], f"decode_{v} w o")
                                 for i, v in enumerate(["multiple", "single"])]),
    "simd_arith::decode": ("wpo", [([(31, 1, 0), (24, 5, i+16*j)], f"decode_{v} w {flag} o")
                                  for i, v in [(14, "vector"), (15, "by_element")] for j, flag in enumerate(["false", "true"])]),
    "decode_dp_1source": ("wo", [([(29, 1, 0), (16, 5, i)], f"decode_dp_1source_{v} 31:1 10:6 5:5 0:5 o")
                                 for i, v in enumerate(["basic", "pauth"])]),
    "decode_copy": ("wo", [([(29, 1, 1)], "decode_ins_element 30:1 16:5 11:4 5:5 0:5 o")] +
                    [([(11, 4, i)], f"decode_{v} 30:1 16:5 5:5 0:5 o")
                     for i, v in zip([0, 1, 3, 5, 7], "dup_element dup_general ins_general smov umov".split())]),
    "decode_vector": ("wfo", [([(21, 1, 0)], "three_same_extra_or_fp16 w f o"),
                              ([(10, 1, 1)], "three_same w f o"), ([(11, 1, 0)], "three_different w f o"),
                              ([(17, 5, 16)], "two_reg_misc w f o"), ([(17, 5, 24)], "across_lanes w f o"),
                              ([(17, 5, 28)], "fp16_two_reg_misc w f o")]),
    "decode_65": ("wo", [([(21, 1, 1)], "decode_65_fma w o")] +
                  [([(13, 3, i)], f"decode_65_{v} w o") for i, v in enumerate(
                      "unpred_arith unary_misc compare compare pred_binary pred_unary compare compare".split())]),
    "decode_04": ("wo", [([(21, 1, i//8), (13, 3, i%8)], "decode_"+v) for i, v in enumerate([
        "pred_binary w o", "reduction w o", "mla_mls w o false", "mla_mls w o true",
        "shift_pred w o", "unary_pred w o", "mad_msb w o false", "mad_msb w o true",
        "arith_zzz w o", "logical_zzz w o", "index_addvl w o", "mul_zzz w o",
        "shift_unpred w o", "adr_movprfx w o", "incdec_vec w o", "cnt_incdec_scalar w o"])]),
    "sme_zero_movt::decode": ("wo", [([(18, 14, 0x3002+(i//2)*16+i%2)], f"decode_{v} w o")
                                     for i, v in enumerate(["zero_mask", "zero_array", "zero_zt0", "movt"])]),
    "is_mop4": ("w", [([(22, 2, 0)], "true"), ([(22, 2, 3), (3, 1, 1)], "true")]),
    # Bit 32 is a free Boolean, the result of is_mop4 on this word.
    "sme::decode": ("wpo", [([(29, 3, group), *tests], "decode_"+v+" w o") for group, tests, v in [
        (4, [(22, 2, 1)], "tmopa"), (4, [(32, 1, 1)], "mop4"), (4, [], "mopa_fp"),
        (5, [(23, 1, 0)], "mem"), (5, [(32, 1, 1)], "mop4"), (5, [], "mopa_int"),
        (6, [(24, 1, 1)], "mul"), (6, [], "mova_add"), (7, [], "za_ldst")]]),
    "decode_mova_add": ("wo", [([(24, 1, 0), *tests], name+" w o") for tests, name in [
        ([(23, 1, 1), (21, 1, 0), (19, 1, 1)], "sme_lut::decode"),
        ([(18, 4, 1), (16, 1, 0), (11, 2, 0)], "sme_za_move::decode"),
        ([(18, 4, 1), (16, 1, 0), (11, 2, 1)], "decode_array"),
        ([(23, 1, 0), (19, 1, 1)], "sme_zero_movt::decode"),
        ([(23, 1, 1), (17, 5, 8)], "decode_addha_addva"), ([(18, 4, 0)], "decode_mova")]]),
    "dp_imm::decode": ("wpo", [([(22, 10, 0x3ce), (0, 5, 31)], "decode_auti_sppc w o"),
                               ([(24, 2, 0)], "decode_pc_rel w p o"), ([(23, 3, 2)], "decode_addsub_imm w o"),
                               ([(22, 4, 6)], "decode_addsub_imm_tags w o"), ([(22, 4, 7)], "decode_minmax_imm w o"),
                               ([(23, 3, 4)], "dp_imm::decode_logical_imm w o"), ([(23, 3, 5)], "decode_move_wide w o"),
                               ([(23, 3, 6)], "decode_bitfield w o"), ([(23, 3, 7)], "decode_extract w o")]),
    "dp_reg::decode": ("wpo", [([(24, 5, group), *fields], "decode_"+v+" w o") for group, fields, v in [
        (10, [], "logical_shifted"), (11, [(21, 1, 0)], "addsub_shifted"), (11, [], "addsub_extended"),
        (27, [], "dp_3source"), (26, [(21, 3, 2)], "cond_compare"), (26, [(21, 3, 4)], "cond_select"),
        (26, [(21, 3, 6), (30, 1, 0)], "dp_2source"), (26, [(21, 3, 6)], "dp_1source")]] +
        [([(21, 8, 0xd0), field], "decode_"+v+" w o") for field, v in [
            ((10, 6, 0), "addsub_carry"), ((10, 5, 1), "rmif"), ((10, 4, 2), "setf"), ((13, 3, 1), "addsub_pt")]]),
    "simd_data::decode": ("wpo", [([(31, 1, 1)], ""),
        ([(19, 10, 0x1e0), (10, 1, 1)], "decode_modified_immediate w o"),
        ([(19, 9, 0x1e0), (10, 1, 1)], ""),
        ([(23, 5, 30), (10, 1, 1)], "decode_shift_by_immediate w o"),
        ([(21, 10, 0x2f0), (10, 6, 1)], "decode_dup_element_scalar w o"),
        ([(21, 8, 0x70), (15, 1, 0), (10, 1, 1)], "decode_copy w o"),
        ([(21, 9, 0x170), (15, 1, 0), (10, 1, 0)], "decode_ext w o"),
        ([(21, 9, 0x70), (15, 1, 0), (10, 2, 0)], "decode_table w o"),
        ([(24, 6, 14), (21, 1, 0), (15, 1, 0), (10, 2, 0)], "decode_luti_neon w o"),
        ([(24, 6, 14), (21, 1, 0), (15, 1, 0), (10, 2, 2)], "decode_permute w o")]),
}
