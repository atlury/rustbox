"""Trace the release scalar A64 decoder over finite selector domains."""
from pathlib import Path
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
helpers = {"from_ftype": ["t"], "fp_reg": ["p", "index"],
           "fprcvt": ["r", "op", "sf", "p", "n", "d", "out"],
           "general": ["p", "sf", "sf", "op", "n", "d", "out"]}
names = {"decode_float"+n: n for n in controls}
names.update({"decode_fprcvt": "fprcvt", "fmov_general": "general", "scalar_fp::fp_reg": "fp_reg"})
prefix = "scalar_fp::<impl at engines/farm64/src/decode/simd_fp/scalar_fp.rs:"


def need(test, context):
    if not test:
        raise ValueError(context)


def trace(name, graph, promoted):
    const = {"Option::<Prec>::None": "3", "false": "0", "true": "1", "RegWidth::X64": "1", "RegWidth::W32": "0",
             "Prec::S": "0", "Prec::D": "1", "Prec::H": "2", "0f32": "zero"}
    const.update(promoted)
    seen = set()
    opcodes = {"2int": (16, 3), "2fix": (16, 3), "dp1": (15, 6), "dp2": (12, 4), "cmp": (14, 2)}

    def operation(fn, a):
        x = a[0]
        if fn in ("bit", "bits"):
            if x == "word":
                at = int(a[1]), 1 if fn == "bit" else int(a[2])
                if at == (12, 4) and name in ("ccmp", "sel"):
                    return "cond"
                if at == (0, 5) and name == "cmp":
                    return "alt"
                if at == (5, 5) and name == "imm":
                    return "reserved"
                need(fields[at] != "op" or at == opcodes[name], at)
                return fields[at]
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
        if fn == "vfp_expand_imm" and x == "imm8" and a[1] in ("16", "32", "64"):
            return "expand"+a[1]
        if fn == "fp_value_as_f32" and a[1].startswith("expand"):
            return f'("imm8", {x}, "{a[1][6:]}")'
        if fn == "Operand::FpImm" and x.startswith(("zero", '("imm8",')):
            return 'tag "zero"' if x == "zero" else x
        raise ValueError((fn, a))

    def visit(i, env, events=(), stack=(), tail=None):
        need(i not in stack, i)
        seen.add(i)
        env = env.copy()

        def val(x):
            x = re.sub(r"^(?:copy |move |const |&)", "", x)
            if x.startswith("_"):
                return env[x]
            if m := re.fullmatch(r"(\d+)_(?:u32|isize|u8)", x):
                return m[1]
            if m := re.fullmatch(r"Mnemonic::(\w+)", x):
                return f'tag "{m[1]}"'
            return const[x]

        def go(dest):
            return visit(int(dest), env, events, stack+(i,), tail)

        for j, step in enumerate(graph[i]):
            last = j == len(graph[i])-1
            if last and step == "return;":
                if name in ("from_ftype", "fp_reg"):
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
            elif match := re.fullmatch(r"((?:copy|move) _\d+) as u(8|64) \(IntToInt\)", rhs):
                x = val(match[1])
                need(x in ("cond",) if match[2] == "8" else x in ("64-scale", "nzcv"), step)
                env[dst] = x
            elif match := re.fullmatch(r"([^()]+)\(([^()]*)\)", rhs):
                fn = match[1]
                args = list(map(val, match[2].split(", ")))
                if fn in ("Instruction::set", "Instruction::push_operand"):
                    need(args[0] == "out" and not tail and (not events) == (fn == "Instruction::set"), step)
                    events += (args[1],)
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
    if name == "fprcvt":
        args, want, kind = "r4 op8 sf2 p3", "rounding r op sf p", "Trace"
    elif name == "general":
        args, want, kind = "p3 sf2 op8", "transfer p sf op", "Trace"
    else:
        args, kind = "sf2 s2 t4 "+controls[name], "Trace"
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
    return (f"def mir_{name} ({ns} : Nat) : {kind} := {expr}\n"
            f"def spec_{name} ({ns} : Nat) : {kind} := {want}\n"
            f"theorem {proof} : ∀ {bind}, mir_{name} {vs} = spec_{name} {vs} := by decide +kernel")


def bank(text, graph):
    # Prec tags S,D,H are checked against the expanded declarations.
    expected = [["_4 = BitAnd(copy _2, const 31_u32);", "_3 = move _4 as usize (IntToInt);",
                 "_6 = discriminant(_1);", "switchInt(move _6) -> [0: bb4, 1: bb3, 2: bb2, otherwise: bb1];"],
                ["unreachable;"]]+[None]*6
    for i, b in enumerate("SDH"):
        table = 7+2*i
        expected[4-i] = [f"_{table} = const register::BANK_{b};", f"_{table+1} = Lt(copy _3, const 32_usize);",
                         f'assert(move _{table+1}, "index out of bounds: the length is {{}} but the index is {{}}", '
                         f'const 32_usize, copy _3) -> [success: bb{5+i}, unwind unreachable];']
        expected[5+i] = [f"_5 = copy _{table}[_3];", "goto -> bb8;"]
    expected.extend([["_0 = scalar_fp::plain(move _5) -> [return: bb9, unwind unreachable];"], ["return;"]])
    need(graph == expected, graph)
    return ("".join(arm_fields.table(text, b, 32) for b in "SDH")+
            "theorem scalar_fp_reg (n : Nat) :\n    "+
            " ∧\n    ".join(f"readBank tab{b} 32 31 n = some (n % 32)" for b in "SDH")+
            " := by\n  exact ⟨"+", ".join(f"valid tab{b} 32 5 n (by decide) (by decide)" for b in "SDH")+"⟩")


def validate(arch, files, out):
    f, = [p for p in files if p.name.startswith("fARM64-")]
    text = f.read_text()
    types = (out/(arch+".types")).read_text()
    need(re.findall(r"^decode::simd_fp::scalar_fp::\tPrec\t(.+)$", types, re.M) ==
         [f"{v}\t{i}\tunit" for i, v in enumerate("SDH")], "Prec")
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
        print(Path(__file__).with_name("scalar.lean.in").read_text(), file=output)
        for pos, sig, body in bodies(text):
            fn = sig[3:].split("(")[0]
            name = "from_ftype" if fn.startswith(prefix) and fn.endswith("::from_ftype") else names.get(fn)
            if not name:
                continue
            types = {"p": "Prec", "out": "&mut Instruction"}
            args = [types.get(v, "u32") for v in helpers.get(name, ["word", "out"])]
            if name == "general":
                args[2] = "RegWidth"
            ret = {"fprcvt": "bool", "fp_reg": "Operand", "from_ftype": "Option<Prec>"}.get(name, "()")
            expected = ", ".join(f"_{i}: {ty}" for i, ty in enumerate(args, 1))
            need(sig == f"fn {fn}({expected}) -> {ret} {{", sig)
            graph = instructions(body)
            claim = bank(text, graph) if name == "fp_reg" else theorem(name, trace(name, graph, promoted))
            key = f.name, text.count("\n", 0, pos)+1, sig
            hits[key] = "scalar_fp", "scalar_"+name
            print(claim, "\n#print axioms scalar_"+name, file=output)
    proofs = [n for _, n in hits.values()]
    need(len(set(proofs)) == len(hits) == len(controls)+len(helpers), proofs)
    check_lean(dest, proofs)
    print(arch, len(hits), "scalar FP decisions and operand traces")
    return hits
