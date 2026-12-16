"""Trace A64 scalar, vector immediate and load/store decisions over finite selector domains."""
from pathlib import Path
import json
import re
import arm_fields
from values import bodies, instructions, check_lean

# The word is partitioned into control fields and symbolic payloads.
# Keys give the low bit and width. The latter stay symbolic through pushes.
fields = {(31, 1): "sf", (29, 1): "s", (22, 2): "t", (19, 2): "r", (16, 3): "op",
          (15, 6): "op", (12, 4): "op", (14, 2): "op", (0, 5): "d", (5, 5): "n",
          (16, 5): "m", (10, 5): "a", (10, 6): "scale", (13, 8): "imm8",
          (21, 1): "hi", (15, 1): "lo", (4, 1): "e", (0, 4): "nzcv"}
controls = {"dp1": "op64", "dp2": "op16", "dp3": "hi2 lo2", "sel": "", "ccmp": "e2",
            "cmp": "op4 alt32", "imm": "reserved32", "2int": "r4 op8", "2fix": "r4 op8 top2"}
helpers = {"route": ["word", "ip", "out"], "atomic": ["size", "a", "r", "op", "rs", "rn", "rt", "out"],
           "classify_reg": ["size", "v", "op", "mode"],
           "from_ftype": ["t"], "fp_reg": ["p", "index"],
           "fprcvt": ["r", "op", "sf", "p", "n", "d", "out"],
           "general": ["p", "sf", "sf", "op", "n", "d", "out"]}
names = {"decode_float"+n: n for n in controls}
names.update({"decode_fprcvt": "fprcvt", "fmov_general": "general", "scalar_fp::fp_reg": "fp_reg"})
vector = {"modified": "q2 op2 mode16 ext2", "predicated": "size4 fixed4 mid8", "duplicate": "size4 fixed64 mid8"}
names.update({"ldst::decode": "route", "emit_atomic": "atomic", "classify_reg": "classify_reg", "decode_modified_immediate": "modified", "decode_fcpy_05": "predicated",
              "decode_fdup_25": "duplicate", "scalar_reg": "scalar_reg",
              "byte_mask": "byte_mask", "fp_immediate": "fp_immediate"})
prefix = "scalar_fp::<impl at engines/farm64/src/decode/simd_fp/scalar_fp.rs:"


def need(test, context):
    if not test:
        raise ValueError(context)


def trace(name, graph, promoted):
    const = {"Option::<Prec>::None": "3", "false": "0", "true": "1", "RegWidth::X64": "1", "RegWidth::W32": "0",
             "Prec::S": "0", "Prec::D": "1", "Prec::H": "2", "0f32": "zero"}
    const["PredQual::Merging"] = "merge"
    const.update(promoted)
    if name == "classify_reg":
        const["Option::<LdStForm>::None"] = "none"
    seen = set()
    opcodes = {"2int": (16, 3), "2fix": (16, 3), "dp1": (15, 6), "dp2": (12, 4), "cmp": (14, 2)}

    def operation(fn, a):
        x = a[0]
        if name == "classify_reg":
            if fn == "Option::<LdStForm>::Some":
                return "some "+x
            if fn == "Shr" and a == ["op", "1"]:
                return "(op >>> 1)"
            if fn == "Shl" and a == ["(op >>> 1)", "2"]:
                return "((op >>> 1) <<< 2)"
            if fn == "BitOr" and a == ["((op >>> 1) <<< 2)", "size"]:
                return "(((op >>> 1) <<< 2) ||| size)"
            if fn == "Gt":
                return f"(if {x} > {a[1]} then 1 else 0)"
        if fn in ("bit", "bits"):
            if x == "word":
                at = int(a[1]), 1 if fn == "bit" else int(a[2])
                if name == "modified":
                    return {(30, 1): "q", (29, 1): "op", (12, 4): "mode", (11, 1): "ext",
                            (0, 5): "d", (16, 3): "abc", (5, 5): "low"}[at]
                if name in vector:
                    fixed = (20, 2) if name == "predicated" else (16, 6)
                    return {(22, 2): "size", fixed: "fixed", (13, 3): "mid",
                            (16, 4): "pg", (5, 8): "imm8"}[at]
                if at == (12, 4) and name in ("ccmp", "sel"):
                    return "cond"
                if at == (0, 5) and name == "cmp":
                    return "alt"
                if at == (5, 5) and name == "imm":
                    return "reserved"
                need(fields[at] != "op" or at == opcodes[name], at)
                return fields[at]
            if x == "mode" and (fn, *a[1:]) in (("bit", "1"), ("bit", "3"), ("bits", "1", "3")):
                return f"(mode >>> {a[1]} &&& {1 if fn == 'bit' else 7})"
            if fn == "bit" and a == ["scale", "5"]:
                return "top"
            if fn == "bit" and x == "alt" and a[1] in ("3", "4"):
                return "(alt >>> "+a[1]+" &&& 1)"
        if fn == "Prec::from_ftype" and x == "t":
            return "optional"
        if fn == "discriminant":
            return "(if prec t = 3 then 0 else 1)" if x == "optional" else x
        if fn == "const Option::<Prec>::Some":
            return x
        if fn == "BitAnd":
            return f"({x} &&& {a[1]})"
        if fn == "Sub" and a == ["64", "scale"]:
            return "64-scale"
        if fn in ("Eq", "<Prec as PartialEq>::eq", "<Prec as PartialEq>::ne"):
            test = "≠" if fn.endswith("::ne") else "="
            return f"(if {x} {test} {a[1]} then 1 else 0)"
        if fn in ("scalar_fp::width_of", "int_holder_prec") and x == "sf":
            return x
        if fn in ("scalar_fp::fp_reg", "scalar_fp::gpr") and a[1] in ("n", "d", "m", "a"):
            return f'{"gp" if fn.endswith("gpr") else "fp"} {x} "{a[1]}"'
        if fn == "v_d1" and x in ("n", "d"):
            return f'tag "{x}.d1"'
        if fn == "Condition::from_u4" and x == "cond":
            return "condition"
        if fn == "Operand::Cond" and x == "condition":
            return 'tag "cond"'
        if fn == "Operand::ImmUnsigned" and x in ("nzcv", "64-scale"):
            return f'tag "{x}"'
        if fn == "Shl" and a == ["abc", "5"]:
            return "high"
        if fn == "BitOr" and a == ["high", "low"]:
            return "imm8"
        if fn == "Shr" and x == "mode" and a[1] in ("1", "2"):
            return "(mode >>> "+a[1]+")"
        if fn == "Mul" and a == ["((mode >>> 1) &&& 3)", "8"]:
            return "(((mode >>> 1) &&& 3) * 8)"
        if fn == "byte_mask" and x == "imm8":
            return "mask"
        if fn == "Operand::ImmUnsigned" and x in ("mask", "imm8"):
            return f'tag "{x}"'
        if fn == "simd_data::vreg" and x == "d":
            return f'tag "{a[1]}"'
        if fn == "scalar_reg" and a == ["d", "64"]:
            return 'tag "D"'
        if fn == "sve_fp::arr" and x == "size":
            return "arr"
        if fn == "sve_fp::zd_of" and x == "word":
            return "d"
        if fn == "sve_fp::zreg" and a == ["d", "arr"]:
            return '("z", size, "d")'
        if fn == "sve_fp::preg_q" and a == ["pg", "merge"]:
            return 'tag "pg/m"'
        if fn == "fp_immediate" and x == "imm8":
            return "fp8"
        if fn == "Operand::FpImm" and x in ("zero", "fp8"):
            return f'tag "{x}"'
        raise ValueError((fn, a))

    def visit(i, env, events=(), stack=(), tail=None):
        need(i not in stack, i)
        seen.add(i)
        env = env.copy()

        def val(x):
            x = re.sub(r"^(?:copy |move |const |&)", "", x)
            if x.startswith("_"):
                return env[x]
            if m := re.fullmatch(r"(\d+)_(?:u32|isize|u8|i32)", x):
                return m[1]
            if m := re.fullmatch(r"Mnemonic::(\w+)", x):
                return f'tag "{m[1]}"'
            if m := re.fullmatch(r"VectorArrangement::(V\w+)", x):
                return m[1]
            return const[x]

        def go(dest):
            return visit(int(dest), env, events, stack+(i,), tail)

        for j, step in enumerate(graph[i]):
            last = j == len(graph[i])-1
            if last and step == "return;":
                if name in ("from_ftype", "fp_reg", "classify_reg"):
                    need(not events, name)
                    return env["_0"]
                if name == "fprcvt":
                    need(env["_0"] == str(int(bool(events))), events)
                return tail or ("[" + ", ".join(events) + "]")
            if last and step == "unreachable;":
                return '[tag "trap"]'
            if last and (m := re.fullmatch(r"goto -> bb(\d+);", step)):
                return go(m[1])
            if last and (m := re.fullmatch(r"switchInt\((.+)\) -> \[(.+)\];", step)):
                x = val(m[1])
                cases = [s.split(": bb") for s in m[2].split(", ")]
                default, dest = cases.pop()
                need(default == "otherwise", step)
                if x == "(if prec t = 3 then 0 else 1)":
                    need([n for n, _ in cases] == ["0", "1"] and graph[int(dest)] == ["unreachable;"], step)
                    env["some"] = int(cases[1][1])
                if x.isdigit():
                    return go(dict(cases).get(x, dest))
                result = go(dest)
                for k, dest in reversed(cases):
                    result = f"(if {x} = {k} then {go(dest)} else {result})"
                return result
            m = re.fullmatch(r"(_\d+) = (.+?)(?: -> \[return: bb(\d+), unwind unreachable\])?;", step)
            need(m and bool(m[3]) == last, step)
            dst, rhs, dest = m.groups()
            if match := re.fullmatch(r"copy \(\((_\d+) as Some\).0: decode::simd_fp::scalar_fp::Prec\)", rhs):
                need(env[match[1]] == "optional" and env.get("some") == i, step)
                env[dst] = "(prec t)"
            elif match := re.fullmatch(r"((?:copy|move) _\d+) as u(8|16|64) \(IntToInt\)", rhs):
                x = val(match[1])
                need(x in {"8": ("cond", "(((mode >>> 1) &&& 3) * 8)"), "16": ("imm8",),
                           "64": ("64-scale", "nzcv", "imm8")}[match[2]], step)
                env[dst] = x
            elif name == "classify_reg" and (match := re.fullmatch(
                    r"LdStForm \{ code: (.+), is_fp: (.+), fp_code: (.+), gp_x: (.+), scale: (.+), is_prfm: (.+) \}", rhs)):
                env[dst] = "("+", ".join(map(val, match.groups()))+")"
            elif match := re.fullmatch(r"Operand::ImmShiftedMsl \{ imm: (.*), msl: (.*) \}", rhs):
                need(val(match[1]) == "imm8", step)
                env[dst] = f'("msl", {val(match[2])}, "imm8")'
            elif match := re.fullmatch(r"([^()]+)\(([^()]*)\)", rhs):
                fn = match[1]
                args = list(map(val, match[2].split(", ")))
                if fn in ("Instruction::set", "Instruction::push_operand"):
                    need(args[0] == "out" and not tail and (not events) == (fn == "Instruction::set"), step)
                    events += (args[1],)
                elif fn == "emit_movi_or_logical":
                    low, op, arr, rd, imm, shift, out = args
                    need(not tail and not events and (rd, imm, out) == ("d", "imm8", "out"), step)
                    tail = f'[("emit", {low}, "d"), ("op", {op}, "{arr}"), ("lsl", {shift}, "imm8")]'
                elif fn in ("decode_fprcvt", "fmov_general"):
                    helper = "general" if fn == "fmov_general" else "fprcvt"
                    need(not events and not tail and name == "2int" and
                         args == ["(prec t)" if v == "p" else v for v in helpers[helper]], step)
                    if helper == "general":
                        tail = "transfer (prec t) sf op"
                    else:
                        need(graph[int(dest)][0].startswith("switchInt(move "+dst+")"), step)
                        env[dst] = "1"
                        hit = visit(int(dest), env, (), stack+(i,), "rounding r op sf (prec t)")
                        env[dst] = "0"
                        miss = go(dest)
                        return f"(if rounding r op sf (prec t) = [] then {miss} else {hit})"
                else:
                    env[dst] = operation(fn, args)
            else:
                env[dst] = val(rhs)
            if dest:
                return go(dest)
        raise ValueError(i)

    env = {f"_{i}": v for i, v in enumerate(helpers.get(name, ["word", "out"]), 1)}
    result = visit(0, env)
    need(seen == set(range(len(graph))), seen)
    return result


def theorem(name, expr):
    proof = "scalar_"+name
    if name == "from_ftype":
        return f"theorem {proof} (t : Nat) : {expr} = prec t := by unfold prec; repeat' first | omega | split"
    result = "Trace"
    if name == "classify_reg":
        result = "Option Form"
        args, want = "size4 v2 op4 mode5", "loadStore size v op mode"
    elif name in vector:
        args = vector[name]
        want = name+" "+" ".join(re.findall("[a-z]+", args))
    elif name == "fprcvt":
        args, want = "r4 op8 sf2 p3", "rounding r op sf p"
    elif name == "general":
        args, want = "p3 sf2 op8", "transfer p sf op"
    else:
        args = "sf2 s2 t4 "+controls[name]
        if name == "2int":
            want = "if s = 0 then integer t sf r op else []"
        elif name == "2fix":
            want = "if s = 0 ∧ t ≠ 2 then fixed (prec t) sf r op top else []"
        else:
            more = " ".join(re.sub(r"\d", "", x) for x in controls[name].split())
            want = f"if sf + s = 0 ∧ t ≠ 2 then {name} (prec t) {more} else []"
    params = re.findall(r"([a-z]+)(\d+)", args)
    bind = " ".join(f"({x} : Fin {n})" for x, n in params)
    ns = " ".join(x for x, _ in params)
    vs = " ".join(x+".val" for x, _ in params)
    return (f"def mir_{name} ({ns} : Nat) : {result} := {expr}\n"
            f"def spec_{name} ({ns} : Nat) : {result} := {want}\n"
            f"theorem {proof} : ∀ {bind}, mir_{name} {vs} = spec_{name} {vs} := by decide +kernel")


def bank(text, graph, name):
    # Prec tags S,D,H are checked against the expanded declarations.
    expected = [["_4 = BitAnd(copy _2, const 31_u32);", "_3 = move _4 as usize (IntToInt);",
                 "_6 = discriminant(_1);", "switchInt(move _6) -> [0: bb4, 1: bb3, 2: bb2, otherwise: bb1];"],
                ["unreachable;"]]+[None]*6
    banks, base, module = "SDH", 7, "scalar_fp"
    if name == "scalar_reg":
        banks, base, module = "BHSDQ", 6, "simd_data"
        expected = [["_4 = BitAnd(copy _1, const 31_u32);", "_3 = move _4 as usize (IntToInt);",
                     "switchInt(copy _2) -> [8: bb5, 16: bb4, 32: bb3, 64: bb2, otherwise: bb1];"]]+[None]*10
    join = len(expected)
    first = join-len(banks)
    for i, b in enumerate(banks):
        table = base+2*i
        expected[first-1-i] = [f"_{table} = const register::BANK_{b};", f"_{table+1} = Lt(copy _3, const 32_usize);",
                         f'assert(move _{table+1}, "index out of bounds: the length is {{}} but the index is {{}}", '
                         f'const 32_usize, copy _3) -> [success: bb{first+i}, unwind unreachable];']
        expected[first+i] = [f"_5 = copy _{table}[_3];", f"goto -> bb{join};"]
    expected.extend([[f"_0 = {module}::plain(move _5) -> [return: bb{join+1}, unwind unreachable];"], ["return;"]])
    need(graph == expected, graph)
    return (
            f"theorem scalar_{name} (n : Nat) :\n    "+
            " ∧\n    ".join(f"readBank tab{b} 32 31 n = some (n % 32)" for b in banks)+
            " := by\n  exact ⟨"+", ".join(f"valid tab{b} 32 5 n (by decide) (by decide)" for b in banks)+"⟩")


def route(graph):
    # A field call must immediately feed its switch. A selected decoder
    # must receive the original inputs and return without further effects.
    seen, memo, defs = set(), {}, []

    def visit(i, called=False):
        if (i, called) in memo:
            return memo[i, called]
        seen.add(i)
        step, = graph[i]
        if step == "return;":
            value = '""'
        elif jump := re.fullmatch(r"goto -> bb(\d+);", step):
            value = visit(int(jump[1]), called)
        else:
            m = re.fullmatch(r"(_\d+) = ([\w:]+)\((.*)\) -> \[return: bb(\d+), unwind unreachable\];", step)
            need(m and not called and int(m[1][1:]) > 3, step)
            reg, fn, args, j = m.groups()
            if fn in ("bit", "bits"):
                a = args.split(", ")
                need(a[0] == "copy _1" and len(a) == (2 if fn == "bit" else 3), step)
                shift, width = [int(re.fullmatch(r"const (\d+)_u32", x)[1]) for x in a[1:]+(["const 1_u32"] if fn == "bit" else [])]
                field, base = next((x,b) for x,b,w in [("hi",24,8), ("mid",21,3), ("lo",10,2)]
                                   if b <= shift and shift+width <= b+w and width > 0)
                seen.add(int(j))
                switch, = graph[int(j)]
                cases = re.fullmatch(rf"switchInt\((?:copy|move) {reg}\) -> \[(.+)otherwise: bb(\d+)\];", switch)
                need(cases, switch)
                value = visit(int(cases[2]))
                for case in reversed(cases[1].removesuffix(", ").split(", ")):
                    label, dest = map(int, case.split(": bb"))
                    arm = visit(dest)
                    if arm != value:
                        value = f'(if ({field} >>> {shift-base} &&& {2**width-1}) = {label} then {arm} else {value})'
                defs.append(f"let b{i} := {value}")
                value = f"b{i}"
            else:
                expect = "move _1, "+("move _2, " if fn == "decode_literal" else "")+"move _3"
                need(args == expect and visit(int(j), True) == '""', step)
                value = '"'+fn+'"'
        memo[i, called] = value
        return value
    result = visit(0)
    need(seen == set(range(len(graph))), seen)
    return "\n  "+"\n  ".join(defs+[result])


def validate(arch, files, out):
    f, = [p for p in files if p.name.startswith("fARM64-")]
    text = f.read_text()
    types = (out/(arch+".types")).read_text()
    need(re.findall(r"^decode::simd_fp::scalar_fp::\tPrec\t(.+)$", types, re.M) ==
         [f"{v}\t{i}\tunit" for i, v in enumerate("SDH")], "Prec")
    variants = "Unsigned Unscaled ImmPost ImmPre RegOff".split()
    need(re.findall(r"^decode::ldst::\tRegVariant\t(.+)$", types, re.M) ==
         [f"{v}\t{i}\tunit" for i, v in enumerate(variants)], "RegVariant")
    promoted = {}
    for index, block in re.findall(r"^const decode_floatdp1::promoted\[(\d+)\]: &Prec = \{\n(.*?)^}", text, re.M | re.S):
        body, = instructions(block)
        need(body[1:] == ["_0 = &_1;", "return;"], body)
        val = ["_1 = Prec::"+v+";" for v in "SDH"].index(body[0])
        promoted[f"decode::simd_fp::scalar_fp::decode_floatdp1::promoted[{index}]"] = str(val)
    hits = {}
    dest = out/(arch+"-scalar.lean")
    with dest.open("w") as output:
        print(arm_fields.lean, file=output)
        for b in "BHSDQ":
            print(arm_fields.table(text, b, 32), file=output)
        print("def swapNames : List String :=", json.dumps(arm_fields.entries(text, "SWAP", 12, "Mnemonic")), file=output)
        print("def rmwNames : List (List String) :=", json.dumps(arm_fields.entries(text, "RMW", 18, "Mnemonic", 8)), file=output)
        print(Path(__file__).with_name("scalar.lean.in").read_text(), file=output)
        print("#print axioms scalar_mask_bounds", file=output)
        for pos, sig, body in bodies(text):
            fn = sig[3:].split("(")[0]
            name = "from_ftype" if fn.startswith(prefix) and fn.endswith("::from_ftype") else names.get(fn)
            if not name:
                continue
            types = {"p": "Prec", "out": "&mut Instruction", "ip": "u64"}
            args = [types.get(v, "u32") for v in helpers.get(name, ["word", "out"])]
            if name == "classify_reg":
                args[3] = "RegVariant"
            if name == "general":
                args[2] = "RegWidth"
            if name in ("byte_mask", "fp_immediate", "scalar_reg"):
                args = ["u32", "u32"] if name == "scalar_reg" else ["u32"]
            ret = {"classify_reg": "Option<LdStForm>", "byte_mask": "u64", "fp_immediate": "f32", "scalar_reg": "Operand",
                   "fprcvt": "bool", "fp_reg": "Operand", "from_ftype": "Option<Prec>"}.get(name, "()")
            expected = ", ".join(f"_{i}: {ty}" for i, ty in enumerate(args, 1))
            need(sig == f"fn {fn}({expected}) -> {ret} {{", sig)
            graph = instructions(body)
            if name == "route":
                claim = "def routeMir (hi mid lo : Nat) : String :="+route(graph)+"""
set_option maxHeartbeats 8000000 in
theorem scalar_route : ∀ (hi : Fin 256) (mid : Fin 8) (lo : Fin 4),
    routeMir hi mid lo = routeSpec hi mid lo := by decide +kernel"""
            elif name == "atomic":
                template = Path(__file__).with_name("atomic.mir.in").read_text().splitlines()
                need([" ".join(block) for block in graph] == template, sig)
                claim = ""
            elif name in ("fp_reg", "scalar_reg"):
                claim = bank(text, graph, name)
            elif name in ("byte_mask", "fp_immediate"):
                need(graph == immediate_graphs[name], graph)
                claim = ""
            else:
                claim = theorem(name, trace(name, graph, promoted))
            key = f.name, text.count("\n", 0, pos)+1, sig
            hits[key] = "scalar_fp", "scalar_"+name
            print(claim, "\n#print axioms scalar_"+name, file=output)
    proofs = [n for _, n in hits.values()]
    need(len(set(proofs)) == len(hits) == len(names)+1, proofs)
    check_lean(dest, ["scalar_mask_bounds", *proofs])
    print(arch, len(hits), "A64 immediate, load/store and scalar FP decisions and operand traces")
    return hits


# Closed instruction sequences corresponding to expand and immediate.
# All call sites supply one byte. The back edge advances i by exactly one.
immediate_graphs = {
    "byte_mask": [
        ["_0 = const 0_u64;", "_2 = const 0_i32;", "goto -> bb1;"],
        ["_4 = copy _2;", "_3 = Lt(move _4, const 8_i32);", "switchInt(move _3) -> [0: bb6, otherwise: bb2];"],
        ["_7 = copy _2;", "_6 = Shl(const 1_u32, move _7);", "_5 = BitAnd(copy _1, move _6);",
         "switchInt(copy _5) -> [0: bb4, otherwise: bb3];"],
        ["_10 = copy _2;", "_9 = Mul(const 8_i32, move _10);", "_8 = Shl(const 255_u64, move _9);",
         "_0 = BitOr(copy _0, move _8);", "goto -> bb5;"],
        ["goto -> bb5;"], ["_2 = Add(copy _2, const 1_i32);", "goto -> bb1;"], ["return;"]],
    "fp_immediate": [
        ["_3 = BitAnd(copy _1, const 64_u32);", "switchInt(copy _3) -> [0: bb1, otherwise: bb2];"],
        ["_2 = const 128_u32;", "goto -> bb3;"], ["_2 = const 124_u32;", "goto -> bb3;"],
        ["_7 = BitAnd(copy _1, const 128_u32);", "_6 = Shl(move _7, const 24_i32);",
         "_8 = Shl(move _2, const 23_i32);", "_5 = BitOr(move _6, move _8);",
         "_10 = BitAnd(copy _1, const 63_u32);", "_9 = Shl(move _10, const 19_i32);",
         "_4 = BitOr(move _5, move _9);", "_0 = f32::<impl f32>::from_bits(move _4) -> [return: bb4, unwind unreachable];"],
        ["return;"]]}
