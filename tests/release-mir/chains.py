"""Check call order and intermediate results against the Rust expression tree."""
from collections import Counter
import json
import re
import subprocess as sp

import bindings
import folded
import lzma_states
import sha2
import word_reads
import patch_reverse
from fragments import errno
from values import bodies, check_lean, declarations, function_contract, instructions, quote, here, lookup

site = r"\{closure@([^:]+):(\d+:\d+: \d+:\d+)\}"
closure = re.compile(r"::\{closure#\d+\}\(_1: (?:&(?:mut )?)?"+site)


method = re.compile(r"^fn (?:\w+::)*<impl at ([^:]+):(\d+:\d+: \d+:\d+)>::(\w+)\((.*)\) -> ")


def sources(reader, paths):
    data = {}
    for line in sp.check_output([reader, "--closures", *sorted(paths)], text = True).splitlines():
        if line.startswith("@"):
            path = line[1:]
            continue
        loc, *fields = line.split("\t")
        data.setdefault((path, loc), []).append(fields)
    return data


def contract(sig, table, spans):
    if m := closure.search(sig):
        rows = spans.get(m.groups(), [])
        if len(rows) != 1:
            return
        row = rows[0][1:]
    elif "closure@" in sig:
        return
    elif (m := method.match(sig)) and (rows := spans.get((m[1], m[2]+"/"+m[3]))):
        if len(rows) != 1:
            return
        owner, *row = rows[0]
        owner, n = owner.split("/")
        if int(n) != len(re.findall(r"(?:^|, )_\d+: ", m[4])):
            return
        expanded = table.get(f"$chain{owner}/{m[3]}/{n}", [])
        if not row or not row[0]:
            direct = function_contract(sig, table, "$chain")
            if not direct or expanded != [direct[0]]:
                return
            row = direct[0]
        elif row not in expanded:
            return
    elif entry := function_contract(sig, table, "$chain"):
        row, _ = entry
    elif m := re.fullmatch(r"fn ((?:\w+::)+)(\w+)\((.*)\) -> .+ \{", sig):
        # Resolve a qualified free function only when the scope and
        # expression rows are in one-to-one correspondence.
        n = len(re.findall(r"(?:^|, )_\d+: ", m[3]))
        scopes = table.get(f"$free/{m[2]}/{n}", [])
        entries = table.get(f"$chain/{m[2]}/{n}", [])
        scope = [v for v in scopes if ("::"+v[0]).endswith("::"+m[1])]
        if len(scopes) != len(entries) or len(scope) != 1:
            return
        row = entries[scopes.index(scope[0])]
    else:
        return
    if "|" in row:
        return [expression(r.split("\t")) for r in "\t".join(row).split("\t|\t")]
    return expression(row)


def expression(row):
    if not row or not row[-1].startswith("="):
        return
    def constant(x):
        if x.startswith("$libc::") and x[7:] in errno:
            return str(errno[x[7:]])
        return x

    ops = []
    for arg in row[:-1]:
        if arg.startswith("!"):
            ops.append((arg[1:], []))
        elif arg:
            ops[-1][1].append(constant(arg))
    return ops, constant(row[-1][1:])


def rename(names, x):
    head, dot, tail = x.partition(".")
    return names[head]+dot+tail if head.startswith("%") else x


def nested(spec, captured):
    """Bind variables from a parent closure used again in a nested one."""
    if isinstance(spec, list):
        return [nested(s, captured) for s in spec]
    if not spec:
        return spec
    ops, result = spec
    names, out = {}, []

    for i, (op, args) in enumerate(ops):
        xs = []
        for arg in args:
            literal = re.fullmatch(r'closure\d+(".*")', arg)
            if not literal or (op.startswith("#record @closure") and not op.startswith("#record @closure @body ")):
                xs.append(rename(names, arg))
                continue
            fields = {}
            for token in json.loads(literal[1]).split("\t"):
                name = token.removeprefix("=").split(".")[0]
                if name in captured:
                    fields[name[1:]] = name
            if op.startswith("#record @closure @body "):
                # An explicit parameter shadows an outer binding of the same name.
                local = op.split()[3:]
                for name in local:
                    fields.pop(name, None)
                op = "#record @closure @body "+" ".join([*fields, *local])
                xs.extend([arg, *fields.values()])
            elif fields:
                xs.append("%"+str(len(out)))
                out.append(("#record @closure @body "+" ".join(fields), [arg, *fields.values()]))
            else:
                xs.append(arg)
        if "$"+op in captured:
            if xs:
                out.append(("#tuple", xs))
            xs = ["$"+op, "%"+str(len(out)-1) if xs else "()"]
            op = "#apply"
        names["%"+str(i)] = "%"+str(len(out))
        out.append((op, xs))
    return out, rename(names, result)


def residual(graph, seen, n, reg, kind, origin):
    """Require the Break payload to reach the conversion and then exit."""
    seen.add(n)
    switch = re.fullmatch(r"(_\d+) = discriminant\("+reg+r"\); switchInt\(move \1\) -> "
                          r"\[0: bb(\d+), 1: bb(\d+), otherwise: bb(\d+)\];", " ".join(graph[n]))
    if not switch:
        raise KeyError(n)
    success, fail, dead = map(int, switch.groups()[1:])
    if graph[dead] != ["unreachable;"]:
        raise KeyError(dead)
    seen.update((fail, dead))
    convert = (r"_0 = <(?:core::\w+::)?"+kind+r"<[^;]+> as FromResidual<"
               r"(?:core::\w+::)?"+kind+r"<[^;]+>>>::from_residual")
    if kind == "Result":
        pattern = (r"(_\d+) = (?:move|copy) \(\("+reg+r" as Break\).0: [^;]+\); "+convert+
                   r"\((?:move|copy) \1\)")
    else:
        pattern = convert+r"\(const (?:core::option::)?Option::<(?:core::convert::)?Infallible>::None\)"
    err = re.fullmatch(pattern+r" -> \[return: bb(\d+), unwind unreachable\];", " ".join(graph[fail]))
    # Infallible leaves only Err. Unit and fmt::Error each have one value.
    if not err and kind == "Result":
        for ty in ("()", "core::fmt::Error"):
            if ", "+ty+"> as Try>::branch(" in origin and any(
                    " as FromResidual<"+prefix+"Result<Infallible, "+ty+">>>::from_residual(" in graph[fail][0]
                    for prefix in ("", "core::result::")):
                tag = re.escape(ty)
                err = re.fullmatch(convert+r"\(const (?:core::result::)?Result::<Infallible, "+tag+
                                   r">::Err\("+tag+r"\)\) -> \[return: bb(\d+), unwind unreachable\];",
                                   " ".join(graph[fail]))
                break
    if not err:
        raise KeyError(fail)
    exits, released = set(), []
    i = int(err.groups()[-1])
    while i not in exits:
        exits.add(i)
        if jump := re.fullmatch(r"drop\((_\d+)\) -> \[return: bb(\d+), unwind unreachable\];", " ".join(graph[i])):
            released.append(jump[1])
            i = int(jump[2])
            continue
        if graph[i] == ["return;"]:
            seen.update(exits)
            return success, released
        jump = re.fullmatch(r"goto -> bb(\d+);", " ".join(graph[i]))
        if not jump:
            break
        i = int(jump[1])
    raise KeyError(i)


def branches(graph, limit, start=0, before=None, covered=None):
    """Walk explicit and default edges. Reject partial or cyclic graphs."""
    pending, paths, seen = [(start, set(), before or [])], [], set()
    while pending:
        n, visited, steps = pending.pop()
        while n not in visited and n < len(graph) and graph[n]:
            visited.add(n)
            *ops, edge = graph[n]
            steps.extend(ops)
            if edge == "return;":
                paths.append([steps+[edge]])
                seen.update(visited)
                break
            if call := re.fullmatch(r"(_\d+ = .+) -> \[return: bb(\d+), unwind unreachable\];", edge):
                n = int(call[2])
                if t := re.fullmatch(r"(_\d+) = <(?:core::\w+::)?(Option|Result)<.+> as Try>::branch\((.+)\)", call[1]):
                    n, released = residual(graph, seen, n, t[1], t[2], call[1])
                    suffix = "".join(" "+r for r in released)
                    steps.append(f"{t[1]} = #try {t[2]}{suffix}({t[3]});")
                else:
                    steps.append(call[1]+";")
            elif guard := re.fullmatch(r"(assert\(.+\)) -> \[success: bb(\d+), unwind unreachable\];", edge):
                steps.append(guard[1])
                n = int(guard[2])
            elif release := re.fullmatch(r"drop\((.+)\) -> \[return: bb(\d+), unwind unreachable\];", edge):
                steps.append(f"drop({release[1]});")
                n = int(release[2])
            elif jump := re.fullmatch(r"goto -> bb(\d+);", edge):
                n = int(jump[1])
            elif (multi := re.fullmatch(r"switchInt\(((?:copy|move) .+)\) -> \[((?:\d+: bb\d+, ){2,})otherwise: bb(\d+)\];", edge)) and not (
                    ops and " = discriminant(" in ops[-1]):
                arms = re.findall(r"(\d+): bb(\d+)", multi[2])
                tags = sorted(t for t, _ in arms)
                if len(set(tags)) != len(tags) or len(paths)+len(pending)+len(tags)+1 > limit:
                    return
                select = "select number "+multi[1]+" "
                for t, dst in arms:
                    pending.append((int(dst), visited.copy(), steps+[select+"#case equal "+t]))
                steps.append(select+"#default "+" ".join(tags))
                n = int(multi[3])
            elif tag := re.fullmatch(r"switchInt\(move (_\d+)\) -> \[([01]): bb(\d+), ([01]): bb(\d+), otherwise: bb(\d+)\];", edge):
                # Check the Option or Result type during translation.
                discr = ops and re.fullmatch(tag[1]+r" = discriminant\((.+)\);", ops[-1])
                if (not discr or tag[2] == tag[4] or graph[int(tag[6])] != ["unreachable;"]
                        or len(paths)+len(pending)+2 > limit):
                    return
                seen.add(int(tag[6]))
                steps.pop()
                pair = f" {tag[1]} {discr[1]}"
                edges = {tag[2]: int(tag[3]), tag[4]: int(tag[5])}
                pending.append((edges["1"], visited.copy(), steps+["sum 1"+pair]))
                steps.append("sum 0"+pair)
                n = edges["0"]
            elif test := re.fullmatch(r"switchInt\((.+)\) -> \[(\d+): bb(\d+), otherwise: bb(\d+)\];", edge):
                if len(paths)+len(pending)+2 > limit:
                    return
                operand = test[2]+" "+test[1]
                pending.append((int(test[4]), visited.copy(), steps+["other "+operand]))
                steps.append("equal "+operand)
                n = int(test[3])
            else:
                return
        else:
            return
    if covered is not None:
        covered.update(seen)
    if len(paths) == limit and (covered is not None or len(seen) == len(graph)):
        return paths


def checked_reads(steps):
    """Bind the guard, its diagnostic arguments and the next load on the success edge."""
    lengths, needed, result = {}, set(), []
    written = Counter(r.split(" ", 1)[0] for r in steps if r.startswith("_"))
    if any(n != 1 for n in written.values()):
        raise KeyError("reused guard registers")
    guards = {}
    rows = iter(steps)
    for row in rows:
        if meta := re.fullmatch(r"(_\d+) = PtrMetadata\(copy (_\d+)\);", row):
            lengths[meta[1]] = meta[2]
        if not row.startswith("assert("):
            result.append(row)
            continue
        if guard := re.fullmatch(r'assert\(!move (_\d+), "attempt to (divide `\{\}` by zero|'
                                r'calculate the remainder of `\{\}` with a divisor of zero)", copy (_\d+)\)', row):
            op = "Div" if guard[2].startswith("divide") else "Rem"
            step = next(rows, "")
            m = re.fullmatch(r"_\d+ = "+op+r"\(move "+guard[3]+r", const ([1-9]\d*)_(u\d+|usize)\);", step)
            if m:
                if not result or result.pop() != f"{guard[1]} = Eq(const {m[1]}_{m[2]}, const 0_{m[2]});":
                    raise KeyError(row)
            else:
                div = re.fullmatch(r"_\d+ = "+op+r"\((?:copy|move) "+guard[3]+r", (?:copy|move) (_\d+)\);", step)
                if not div or not result or not re.fullmatch(
                        guard[1]+r" = Eq\(copy "+div[1]+r", const 0_u(?:8|16|32|64|128|size)\);", result.pop()):
                    raise KeyError(row)
                result.append("other 0 copy "+div[1])
            result.append(step)
            continue
        test = re.fullmatch(r'assert\((?:move|copy) (_\d+), "index out of bounds: the length is \{\} '
                            r'but the index is \{\}", ((?:move|copy) _\d+|const \d+_usize), '
                            r'(copy _\d+|const \d+_usize)\)', row)
        step = next(rows, "")
        # A closure can reload a shared slice between its guard and load.
        alias = re.fullmatch(r"(_\d+) = no_retag copy (\((?:\(\*_\d+\)|_\d+)\.\d+: &\[.+\]\));", step)
        if alias:
            step = next(rows, "")
        boxed = []
        if core := re.fullmatch(r"(_\d+) = no_retag copy \(\(\*_\d+\)\.\d+: &lzma::engine::LzmaEncCore\);", step):
            box = re.fullmatch(r"(_\d+) = no_retag copy \(\(\(\*"+core[1]+r"\)\.(\d+): alloc::boxed::Box<"
                               r"(\[u16; (?:12|192)\])>\)\.0: core::ptr::Unique<\3>\);", next(rows, ""))
            if not box:
                raise KeyError(row)
            ptr = re.fullmatch(r"(_\d+) = copy "+box[1]+r" as \*const "+re.escape(box[3])+r" \(BoxDerefTransmute\);",
                               next(rows, ""))
            if not ptr:
                raise KeyError(row)
            boxed = [step, f"{ptr[1]} = #box {core[1]} {box[2]} {box[3]} {box[1]};"]
            step = next(rows, "")
            if not re.fullmatch(r"_\d+ = copy \(\*"+ptr[1]+r"\)\[_\d+\];", step):
                raise KeyError(row)
        projection = re.fullmatch(r"(_\d+) = (?:copy |&)\((.+\])(\.\d+: .+)\);", step)
        if projection:
            step = f"{projection[1]} = copy {projection[2]};"
        load = re.fullmatch(r"(_\d+) = (?:(?:no_retag )?copy |&)(.+)\[(_\d+|\d+ of \d+)\];", step)
        if not test or not load or not result:
            raise KeyError(row)
        cond, bound, index = test.groups()
        proof = f"{cond} = Lt({index}, {bound.replace('move ', 'copy ')});"
        if cond not in guards:
            if result.pop() != proof:
                raise KeyError(row)
        elif guards[cond] != proof:
            raise KeyError(row)
        guards[cond] = proof if row.startswith("assert(copy ") else None
        dest, base, offset = load.groups()
        if alias and base != f"(*{alias[1]})":
            raise KeyError(row)
        pos = index.split()[1].removesuffix("_usize")
        if offset != (pos if pos.startswith("_") else f"{pos} of {int(pos)+1}"):
            raise KeyError(row)
        if bound.startswith("const "):
            size = bound.split()[1].removesuffix("_usize")
        else:
            reg = bound.split()[1]
            source = lengths[reg]
            if alias:
                if result[-2:] != [f"{source} = no_retag copy {alias[2]};", f"{reg} = PtrMetadata(copy {source});"]:
                    raise KeyError(row)
            elif base != f"(*{source})":
                raise KeyError(row)
            needed.add(reg)
            size = "slice"
        if alias:
            result.append(alias[0])
        suffix = " #field "+projection[3] if projection else ""
        result.extend(boxed)
        result.append(f"{dest} = #checked {size}({index}, {base}){suffix};")
    # Keep metadata when source also uses len().
    used = set(re.findall(r"_\d+\b", "\n".join(x for x in result if " = PtrMetadata(" not in x)))
    return [r for r in result if r.split(" ", 1)[0] not in needed-used]


def static_arrays(f, text, arrays=None):
    from numeric import table_words
    emitted = set(re.findall(r"^alloc\d+ \(static: (\w+), size:", text, re.M))
    if not emitted:
        return {}
    source = (f.parent.parent/"declarations"/(f.stem+".rs")).read_text()
    names = Counter(re.findall(r"\bstatic (?:mut )?(\w+):", source))
    verified = {}
    if arrays is None:
        arrays = {}
    for name, bits, count, seq in re.findall(
            r"\bstatic (\w+): \[u(8|16|32|64); (\d+)\] =\s*\[([\da-fA-Fx_,\s]+)\];", source):
        if name not in emitted or names[name] != 1:
            continue
        width = int(bits)//8
        try:
            values = [int(n, 0) for n in seq.strip().removesuffix(",").split(",")]
            slot, actual = table_words(text, name, width*int(count), width)
        except ValueError:
            continue
        if values != actual or slot in verified:
            raise ValueError((name, slot))
        verified[slot] = (name, "u"+bits, count)
        arrays[name] = actual
    for name, literal in re.findall(r'\bstatic (\w+): &str =\s*"([ -!#-\[\]-~]+)";', source):
        if name not in emitted or names[name] != 1:
            continue
        ref = set(re.findall(rf"^(alloc\d+) \(static: {name}, size: 16, align: 8\) \{{\n"
                             r" +╾─+(alloc\d+)<imm>─+╼ ([0-9a-f ]+)│ [^\n]*\n\}", text, re.M))
        if len(ref) != 1:
            continue
        slot, data, raw = ref.pop()
        if bytes.fromhex(raw) != len(literal).to_bytes(8, "little"):
            raise ValueError(name)
        _, actual = table_words(text, name, len(literal), 1, allocation=data)
        if bytes(actual) != literal.encode() or slot in verified:
            raise ValueError((name, slot))
        verified[slot] = (name, "str", None)
        arrays[name] = actual
    if f.name.startswith("binbun_x86-"):
        for name, size in (("MODRM16", 32), ("MODRM32", 32), ("VSIB_BASE", 64),
                           ("UISA_VSIB_BASE", 128), ("SIB_BASE0", 128), ("MODRM64ALT32", 128)):
            if len(arrays["NT_"+name+"_TAB"]) != size:
                raise ValueError(name)
        offsets = arrays["MNEM_OFFS"]
        if not (offsets[0] == 0 and offsets[-1] == len(arrays["INTEL_TEXT"])
                and all(i <= j for i, j in zip(offsets, offsets[1:]))):
            raise ValueError("mnemonic offsets")
        for x in arrays["INSTRUCTIONS"]:
            if x % 2048 + 1 >= len(offsets) or x // 8388608 % 64 >= len(arrays["FLAGS"]):
                raise ValueError(("instruction index", x))
            slot = arrays["OPSEQS"][x // 2048 % 4096]
            if slot % 8192 + slot // 8192 > len(arrays["SEQUENCES"]):
                raise ValueError(("operand range", x, slot))
    return verified


def array_literal(body, rows):
    """Read a promoted array of literal values and shared reborrows."""
    types = dict(re.findall(r"^    let (?:mut )?(_\d+): (.*);$", body, re.M))
    arr = re.fullmatch(r"\[(.+); (\d+)\]", types.get("_1", ""))
    if not arr or types.get("_0") != "&"+types["_1"] or not rows:
        return
    elem, size = arr.groups()
    init = re.fullmatch(r"_1 = \[(.*)\];", rows[-1])
    if not init:
        return
    refs = {}

    def literal(x):
        if m := re.fullmatch(r"(?:move |copy )(_\d+)|&\(\*(_\d+)\)", x):
            return refs[m[1] or m[2]]
        if elem == "&str" and x.startswith('const "') and re.fullmatch("const "+bindings.literal_text, x):
            return x[6:]
        if re.fullmatch(bindings.scalar, elem) and (m := re.fullmatch(r"const (-?\d+)_"+elem, x)):
            return m[1]
        raise KeyError(x)

    try:
        for stmt in rows[:-1]:
            m = re.fullmatch(r"(_\d+) = (.+);", stmt)
            if not m or m[1] in ("_0", "_1") or m[1] in refs or types[m[1]] != elem:
                return
            refs[m[1]] = literal(m[2])
        items = [literal(x) for x in init[1].split(", ")] if init[1] else []
        if len(items) == int(size):
            return elem, items
    except KeyError:
        return


def promoted_value(body, init):
    """Check the value, element widths, borrow and destination type together."""
    if m := re.fullmatch(r"_1 = (?:core::option::)?Option::<bool>::Some\(const (true|false)\);", init):
        ty, op, vals = "core::option::Option<bool>", "Some", [m[1]]
    elif m := re.fullmatch(r"_1 = Option::<u64>::Some\(const (\d+)_u64\);", init):
        ty, op, vals = "core::option::Option<u64>", "Some", [m[1]]
    elif m := re.fullmatch(r'_3 = const ("[a-zA-Z0-9_-]+"); _2 = &\(\*_3\); _1 = Option::<&str>::Some\(move _2\);', init):
        if "let mut _2: &str;\n    let mut _3: &str;" not in body:
            return
        ty, op, vals = "core::option::Option<&str>", "Some", [m[1]]
    elif m := re.fullmatch(r"_1 = \(const (\d+)_(u8|u32|i64), const (true|false|\d+_\2)\);", init):
        other = m[2] if "_" in m[3] else "bool"
        ty, op, vals = f"({m[2]}, {other})", "#tuple", [m[1], m[3].split("_")[0]]
    elif m := re.fullmatch(r"_1 = \[const (\d+)_(u8|u64); (\d+)\];", init):
        ty, op, vals = f"[{m[2]}; {m[3]}]", "#repeat "+m[3], [m[1]]
    else:
        return
    if f"let mut _0: &{ty};\n    let mut _1: {ty};" in body:
        return op, vals, "&"+ty


def promotions(text):
    """Accept a checked initializer followed by returning its reference."""
    data = {}
    # Prefer the fully qualified element type on the MIR return place.
    for name, header, local in re.findall(
            r"^const (\w+): (&?\[.+; \d+\]) = (?:\{\n    let mut _0: (\[.+; \d+\]);|const b\")", text, re.M):
        key = "array:"+name
        data[key] = None if key in data else local or header
    for m in re.finditer(r"^const ([^\n]+::promoted\[\d+\]): [^\n]+ = \{\n(.*?)^\}", text, re.M | re.S):
        graph = instructions(m[2])
        tail = ["_0 = &_1;", "return;"]
        ty = "("+bindings.scalar+")"
        if len(graph) == 1 and graph[0][-2:] == tail:
            if value := promoted_value(m[2], " ".join(graph[0][:-2])):
                data[m[1]] = value
            elif arr := array_literal(m[2], graph[0][:-2]):
                data[m[1]] = arr
        if len(graph) == 1 and graph[0][1:] == tail:
            if val := re.fullmatch(r"_1 = (const .+|(?:\w+::)+\w+);", graph[0][0]):
                data[m[1]] = val[1].removeprefix("const ")
                if sizes := re.search(r"let mut _0: (&\[.+; \d+\]);\n    let mut _1: (.+);", m[2]):
                    if sizes[1] == "&"+sizes[2]:
                        data[m[1]+":type"] = sizes[1]
            elif val := re.fullmatch(r"_1 = core::ops::Range::<"+ty+r"> \{ start: const (\d+)_\1, end: const (\d+)_\1 \};",
                                     graph[0][0]):
                data[m[1]] = ("Range", *val.groups())
        elif len(graph) == 2 and graph[1] == tail and len(graph[0]) == 1:
            if val := re.fullmatch(r"_1 = core::ops::RangeInclusive::<"+ty+r">::new\(const (\d+)_\1, const (\d+)_\1\)"
                                   r" -> \[return: bb1, unwind unreachable\];", graph[0][0]):
                data[m[1]] = ("RangeInclusive", *val.groups())
    return data


# Model a borrowed wrapper by its shared view. Restrict both the receiver
# and result, including the full paths rustc emits in the local types.
views = {
    "alloc::ffi::CString": ("alloc::ffi::CString", "core::ffi::CStr"),
    "Cow<'_, str>": ("alloc::borrow::Cow<'_, str>", "str"),
    "Cow<'_, [u8]>": ("alloc::borrow::Cow<'_, [u8]>", "[u8]"),
    "RcStr": ("value::RcStr", "str"),
    "MatchTable": ("table::MatchTable", "[u32]"),
    "Files<'_>": ("rustbox_sys::primitives::Files<'_>", "rustbox_sys::primitives::Sys"),
    "rustbox_sys::primitives::Files<'_>": ("rustbox_sys::primitives::Files<'_>", "rustbox_sys::primitives::Sys"),
    "PathBuf": ("rustbox_init_abi::fs::PathBuf", "rustbox_init_abi::fs::Path"),
}


def sum_literal(rhs, ty, table):
    """Check both the destination type and the selected payload before packing."""
    result = re.fullmatch(r"const (?:core::result::)?Result::<([^,]+), ([^,]+)>::(Ok|Err)\((.+)\)", rhs)
    option = re.fullmatch(r"const (?:core::option::)?Option::<([^,]+)>::Some\((.+)\)", rhs)
    if result:
        left, right, tag, x = result.groups()
        params, payload = f"Result<{left}, {right}>", left if tag == "Ok" else right
        prefix = "core::result::"
    elif option:
        payload, x = option.groups()
        params, tag, prefix = f"Option<{payload}>", "Some", "core::option::"
    else:
        return
    def qualify(m):
        name = m[0]
        choices = [k for k in table if k.endswith("::"+name)]
        return choices[0] if name not in table and len(choices) == 1 else name

    if ty != prefix+params and ty != prefix+re.sub(r"(?<=[< ])[A-Z]\w*(?=[,>])", qualify, params):
        return
    if x in ("true", "false") and payload == "bool":
        return tag, x
    if re.fullmatch(bindings.scalar, payload) and re.fullmatch(r"-?\d+_"+payload, x):
        n = int(x.partition("_")[0])
        top = 1 << (int(payload[1:].replace("size", "64")) - (payload[0] == "i"))
        if (-top if payload[0] == "i" else 0) <= n < top:
            return tag, x
    owner, sep, variant = x.rpartition("::")
    if sep and owner == payload and any(r[0] == variant and r[-1] == "unit" for r in lookup(table, owner)):
        return tag, x


def callback_fields(sig, body):
    """Match zero-sized captures to their debug constants and unique slots."""
    if not closure.search(sig):
        return {}
    fields = {}
    kinds = re.findall(r"^    debug (\w+) => const ZeroSized: (\{closure@[^}]+\});", body, re.M)
    kinds += re.findall(r"^    debug (\w+) => const (rustbox_sys::paths::Paths)\(\(\)\);", body, re.M)
    for name, ty in kinds:
        slots = set(re.findall(r"no_retag copy (\((?:\(\*_1\)|_1)\.(\d+): &"+re.escape(ty)+r"\));", body))
        if len(slots) == 1:
            place, i = slots.pop()
            fields[place] = (int(i), name, ty)
    return fields


bit_fields = {"arg0.container", "arg0.bits_consumed"}
regex_fields = {"arg0.eng", "arg0.glushkov", "arg0.pre_len"}


def versions(steps, regs, types, number):
    """Give unborrowed scalar locals a new name at each write along this path."""
    writes = Counter(r.partition(" = ")[0] for r in steps if r.startswith("_"))
    changed = {x for x, n in writes.items() if n > 1 or x in regs}
    if not changed:
        return steps, number
    for x in changed:
        ty = types.get(x) or regs[x][1]
        if not re.fullmatch(bindings.scalar+"|bool", ty):
            raise KeyError(x)
        # Never rename a quoted token, a projected place, an address or a borrow.
        for r in steps:
            if '"' in r and not re.fullmatch(r'assert\([^"]+, "[^"_]+", [^"]+\)', r):
                raise KeyError(x)
            if re.search(r"(?<!copy )(?<!move )\b"+x+r"\b(?! = )", r):
                raise KeyError(x)
    names, out = {}, []
    written = set(regs)
    for r in steps:
        dest, sep, rhs = r.partition(" = ")
        if not sep:
            dest, rhs = "", r
        rhs = re.sub(r"\b_\d+\b", lambda m: names.get(m[0], m[0]), rhs)
        if dest in changed:
            # Only the last write must reach the MIR return place.
            writes[dest] -= 1
            if dest == "_0" and not writes[dest]:
                names.pop(dest)
            elif dest == "_0" or dest in written:
                number += 1
                target = f"_{number}"
                types[target] = types.get(dest) or regs[dest][1]
                names[dest] = dest = target
            else:
                written.add(dest)
        out.append(dest+sep+rhs)
    return out, number


def vector_init(steps, types, ceiling):
    """Recover the expanded vec! array write from its three lowered statements."""
    for i, row in enumerate(steps):
        m = re.fullmatch(r"(_\d+) = copy \((_\d+)\.0: core::ptr::Unique<core::mem::MaybeUninit<"
                         r"(\[([^;]+); (\d+)\])>>\) as \*const core::mem::MaybeUninit<\3> \(BoxDerefTransmute\);", row)
        if not m:
            continue
        ptr, box, array, elem, n = m.groups()
        slot = f"core::mem::MaybeUninit<{array}>"
        init = f"((((*{ptr}).1: core::mem::ManuallyDrop<{array}>).0: core::mem::MaybeDangling<{array}>).0: {array})"
        store = re.fullmatch(re.escape(init)+r" = (\[.+\]);", steps[i+1])
        take = re.fullmatch(r"(_\d+) = alloc::boxed::box_assume_init_into_vec_unsafe::<(.+), "+n+r">\(move "+box+r"\);",
                            steps[i+2])
        if not store or not take or types[ptr] != "*const "+slot or types[box] != "alloc::boxed::Box<"+slot+">":
            raise KeyError(row)
        dst, item = take.groups()
        if not re.fullmatch(r"(?:\w+::)*"+re.escape(item), elem):
            raise KeyError(row)
        alloc = f"{box} = Box::<[{item}; {n}]>::new_uninit();"
        args = store[1][1:-1].split(", ")
        if (alloc not in steps[:i] or types[dst] != "alloc::vec::Vec<"+elem+">"
                or len(args) != int(n) or any(not re.fullmatch(r"(?:move|copy) _\d+", x) for x in args)
                or any(len(re.findall(r"\b"+reg+r"\b", " ".join(steps))) != count for reg,count in ((ptr,2),(box,3)))):
            raise KeyError(row)
        steps[steps.index(alloc)] = alloc.replace("Box::", "alloc::boxed::Box::")
        ceiling += 1
        temp = "_"+str(ceiling)
        types[temp], types[ptr] = types[box], array
        steps[i:i+3] = [f"{ptr} = {store[1]};",
                        f"{temp} = alloc::intrinsics::write_box_via_move(move {box}, move {ptr});",
                        steps[i+2].replace("move "+box+")", "move "+temp+")")]
    return ceiling


def translate(sig, body, table, tables, spans, constants, widths=None, path=None):
    if closure.search(sig) and sig.endswith(" -> () {") and instructions(body) == [["return;"]]:
        return [], "()", [], []
    parsed = bindings.linear(sig, body, path or instructions(body), table, tables, cleanup=False, imports=True)
    if not parsed:
        return
    regs, operand, steps, start = parsed
    types = dict(re.findall(r"^\s+let (?:mut )?(_\d+): (.*);$", body.partition("    bb0:")[0], re.M))

    ceiling = max((int(n) for n in re.findall(r"_(\d+): ", sig+body)), default=0)
    steps, ceiling = versions(steps, regs, types, ceiling)
    if "BoxDerefTransmute" in body:
        ceiling = vector_init(steps, types, ceiling)
    for place, (_, name, ty) in callback_fields(sig, body).items():
        for dest in re.findall(r"(_\d+) = no_retag copy "+re.escape(place)+";", body):
            if types.get(dest) != "&"+ty:
                return
        regs[place] = "$"+name, "&"+ty

    # A mutable borrow can invalidate a scalar local's existing value.
    # Its post-call value cannot be recovered from the original binding.
    for i, stmt in enumerate(steps):
        if m := re.fullmatch(r"_\d+ = &mut (_\d+);", stmt):
            if (re.fullmatch(bindings.scalar+"|bool|char", types.get(m[1], ""))
                    and re.search(r"\b"+m[1]+r"\b", " ".join(steps[i+1:]))):
                return
    continued = {}

    def callback_value(ref):
        rows = spans.get(ref, [])
        if len(rows) != 1:
            raise KeyError(ref)
        arity, *expr = rows[0]
        return "closure"+arity+quote("\t".join(expr)), "callback"

    def promotion(promoted):
        scope = sig.split("(", 1)[0][3:]
        owner = promoted[1]
        while generic := re.search(r"::<[^<>]*(?:<[^<>]*>[^<>]*)*>", owner):
            owner = owner[:generic.start()]+owner[generic.end():]
        pattern = r"\w+".join(map(re.escape, re.split(r"<impl at [^>]+>", scope)))
        if not re.fullmatch(r"(?:\w+::)*"+pattern, owner):
            raise KeyError(owner)
        return constants[scope+promoted[2]]

    def named_array(name, ty):
        leaf = name.rsplit("::", 1)[-1]
        if ([v[0] for v in table.get("$literal"+leaf, [])] != [name] or
                constants.get("array:"+leaf) != ty):
            raise KeyError(name)
        return "$"+name

    def atom(x, dest=None):
        if dest and re.fullmatch(r"&?\[u\d+; \d+\]", types[dest]):
            if m := re.fullmatch(r"const ((?:\w+::)*[A-Z_][A-Z_0-9]*)", x):
                return named_array(m[1], types[dest]), types[dest]
        if cast := re.fullmatch(r"copy (_\d+) as (&(?:mut )?dyn .+) \(PointerCoercion\(Unsize, Implicit\)\)", x):
            value, source = regs[cast[1]]
            target = cast[2]
            if types.get(dest) != target:
                raise KeyError(x)
            if target == "&mut dyn core::fmt::Write" and source == "&mut Formatter<'_>":
                return value, target
            if target == "&dyn core::fmt::Debug" and re.fullmatch(
                    r"&(?:usize|core::option::Option<zrip_core::(?:Compress|Decompress)Error>)", types.get(cast[1], "")):
                return value, target
            if target == "&mut dyn for<'a> core::ops::FnMut(&'a [u8]) -> core::option::Option<alloc::vec::Vec<u8>>" and source == "&mut F":
                return value, target
            if (re.fullmatch(r"&mut dyn (?:for<[^>]+> )?(?:core::ops::)?FnMut\(.+\) -> .+", target) and
                    re.fullmatch(r"&mut \{closure@[^}]+\}", types.get(cast[1], ""))):
                return value, target
            raise KeyError(x)
        if string := re.fullmatch(r"const \{(alloc\d+): &&str\}", x):
            name, ty, n = constants[string[1]]
            if ty != "str":
                raise KeyError(x)
            return "$"+name, "&&str"
        if m := re.fullmatch(r"const \{(alloc\d+): &\[(u\d+); (\d+)\]\}"
                             r"( as &\[\2\] \(PointerCoercion\(Unsize, Implicit\)\))?", x):
            name, ty, n = constants[m[1]]
            if (ty, n) != (m[2], m[3]):
                raise KeyError(x)
            return "$"+name, f"&[{ty}]" if m[4] else f"&[{ty}; {n}]"
        if m := re.fullmatch(r"copy (_\d+) as &mut \[(.+)\] \(PointerCoercion\(Unsize, Implicit\)\)", x):
            ref, elem = m.groups()
            value, ty = regs[ref]
            if not re.fullmatch(r"&mut \["+re.escape(elem)+r"; \d+\]", types.get(ref, ty)):
                raise KeyError(x)
            return value, "&mut ["+elem+"]"
        if promoted := re.fullmatch(r"const (.+)(::promoted\[\d+\])", x):
            value = promotion(promoted)
            if isinstance(value, tuple):
                if len(value) != 4:
                    raise KeyError(x)
                kind, t, lo, hi = value
                return f"#between {str(kind == 'RangeInclusive').lower()} {lo} {hi}", f"{kind}::<{t}>::contains::<{t}>"
            x = "const "+value
        if m := re.fullmatch("const ZeroSized: "+site, x):
            return callback_value(m.groups())
        if m := re.fullmatch(r"(?:copy|move) \(\((_\d+) as Continue\).0: (.+)\)", x):
            return continued[m[1]], m[2]
        if m := re.fullmatch(r"(?:copy|move) \(\(\((_\d+) as Continue\).0: (\([^()]+\))\)\.(\d+): (.+)\)", x):
            src, payload, field, ty = m.groups()
            if (not types[src].endswith(", "+payload+">") or not re.fullmatch(r"\([^(),]+(?:, [^(),]+)+\)", payload)
                    or any(s.count("<") != s.count(">") for s in payload[1:-1].split(", "))
                    or payload[1:-1].split(", ")[int(field)] != ty):
                raise KeyError(x)
            return continued[src]+"."+field, ty
        if m := re.fullmatch(r"copy \(\(\((_\d+) as Continue\).0: libc::stat\)\.(\d+): (.+)\)", x):
            src, field, ty = m.groups()
            layout = lookup(tables.get("libc", {}), "stat")
            if (len(layout) != 1 or len(layout[0]) != 1 or not layout[0][0].startswith("named ")
                    or not types[src].endswith(", libc::stat>") or types[dest] != ty):
                raise KeyError(x)
            return continued[src]+"."+layout[0][0].split()[1+int(field)], ty
        if re.fullmatch(r"const (?:core::option::)?Option::<.+>::None", x):
            return "$None", "constant"
        if re.fullmatch(r"const '(?:[^']|\\.)'", x):
            return x[6:], "char"
        if re.fullmatch(r"const (?:\w+::)+\w+", x):
            if m := closure.search(sig):
                module = m[1].rsplit("/", 1)[-1].removesuffix(".rs")
                local = re.fullmatch(r"const (?:\w+::)*"+re.escape(module)+r"::([A-Z_][A-Z_0-9]*)", x)
                if local and sig.startswith("fn "+module+"::"):
                    return "$"+local[1], "constant"
            return "$"+x[6:], "constant"
        if re.match(r"^<(?:alloc::)?(?:rc::)?Rc<[^;]+> as Deref>::deref\(", x) or re.match(
                r"^<(?:alloc::vec::)?Vec<[^;]+> as DerefMut>::deref_mut\(", x):
            return operand(x[x.index("(")+1:-1])
        if (tables.get("binbun_x86") is table and
                (m := re.fullmatch(r"<State as DerefMut>::deref_mut\(((?:copy|move) _\d+)\)", x))):
            a, ty = operand(m[1])
            if (ty not in ("&mut State", "&mut generated::state::State") or
                    types[reg] != "&mut generated::state::Fields" or not re.fullmatch(r"arg\d+", a)):
                raise KeyError(x)
            return a, types[reg]
        if (tables.get("binbun_x86") is table and
                (m := re.fullmatch(r"<State as Deref>::deref\(((?:copy|move) _\d+)\)", x))):
            a, ty = operand(m[1])
            if ty not in ("&State", "&mut State", "&generated::state::State") or types[reg] != "&generated::state::Fields":
                raise KeyError(x)
            return a, "&generated::state::Fields"
        if m := re.fullmatch(r"<(.+) as Deref>::deref\(((?:copy|move) (_\d+))\)", x):
            pair = views.get(m[1])
            if pair:
                v, ty = operand(m[2])
                owner, result = pair
                if types.get(m[3], ty) == "&"+owner and types[reg] == "&"+result:
                    return (v+".sys" if result.endswith("::Sys") else v), types[reg]
        return operand(x)

    calls, aliases, targets = [], [], []
    written = set()
    # Synthetic results of range construction and field arithmetic must
    # be distinct from all real locals and each other.
    def fresh():
        reg = "_"+str(len(calls)+ceiling)
        if not calls or reg in targets:
            raise KeyError(reg)
        return reg

    if path and any(r.startswith("assert(") for r in steps):
        steps = checked_reads(steps)
    stream = iter(steps)
    for stmt in stream:
        if unique := re.fullmatch(r"(_\d+) = no_retag copy \((.+)\.0: core::ptr::Unique<(.+)>\);", stmt):
            slot, place, item = unique.groups()
            ptr = re.fullmatch(r"(_\d+) = copy "+slot+r" as \*const "+re.escape(item)+r" \(BoxDerefTransmute\);",
                               next(stream, ""))
            if (not ptr or slot in regs or ptr[1] in regs or types[slot] != "core::ptr::Unique<"+item+">"
                    or types[ptr[1]] != "*const "+item):
                return
            key, ty = operand("copy "+place)
            if (ty == "&Box<Stmt>" and item == "rustbox_awk_syntax::ast::Stmt" and
                    sig.startswith("fn machine::") and table.get("$usemachine::/Stmt") == [[item]] and
                    table.get("$usemachine::/Box") == [["alloc::boxed::Box"]]):
                ty = "&Box<"+item+">"
            if ty.lstrip("&").removeprefix("mut ") not in ("alloc::boxed::Box<"+item+">", "Box<"+item+">"):
                return
            # A raw pointer may only feed an immediate borrow or copy of its pointee.
            access = re.fullmatch(r"(_\d+) = (copy |&mut |&)\(\*"+ptr[1]+r"\);", next(stream, ""))
            if not access or access[1] in regs or access[1] in (slot, ptr[1]):
                return
            result, mode = access.groups()
            if types[result] != mode.removeprefix("copy ")+item:
                return
            aliases.append((len(calls), result, key))
            regs[result] = "@"+result, types[result]
            continue
        if stmt.startswith("// DBG: "):
            continue
        if release := re.fullmatch(r"drop\((.+)\);", stmt):
            place, _ = operand("move "+release[1])
            calls.append(("#drop", [place]))
            targets.append(None)
            continue
        if write := re.fullmatch(r"(\(\(\*(_\d+)\)\.\d+: .+\)) = (.+);", stmt):
            if not regs[write[2]][1].startswith("&mut "):
                return
            key, ty = operand("copy "+write[1])
            if (ty == "core::option::Option<bool>" and
                    (bit := re.fullmatch(r"const core::option::Option::<bool>::Some\((true|false)\)", write[3]))):
                x = "%"+str(len(calls))
                calls.append(("Some", [bit[1]]))
                targets.append(fresh())
                if widths is not None:
                    widths.append((["bool"], ty))
            elif update := re.fullmatch(r"(Add|Sub|BitXor|BitAnd|BitOr|Shr|Shl)\((.+), ((?:copy|move|const) .+)\)", write[3]):
                if not re.fullmatch(bindings.scalar, ty):
                    return
                left, right = atom(update[2]), atom(update[3])
                if update[1] in ("Shr", "Shl"):
                    scale = (tables.get("binbun_x86") is table and vsib.fullmatch(sig) and
                             key == "arg0.scale" and update[1] == "Shl" and left == ("1", "u8") and
                             ty == right[1] == "u8" and right[0].startswith("@") and
                             (len(calls), right[0][1:], "arg0.sibscale") in aliases)
                    if not scale and (left[1] != ty or not right[0].isdigit() or
                                      int(right[0]) >= int(ty[1:].replace("size", "64"))):
                        return
                elif left[1] != ty or right[1] != ty:
                    return
                if left[0] in written or right[0] in written:
                    if (left[0] not in ("arg0.hist_end", "arg0.bits_consumed") or left[0] != key
                            or right[0] in written or not path):
                        return
                    left = "%"+str(len(calls)), ty
                    calls.append(("#load "+key, []))
                    targets.append(fresh())
                x = "%"+str(len(calls))
                calls.append((update[1], [left[0], right[0]]))
                if widths is not None:
                    widths.append(([left[1], right[1]], ty))
                targets.append(fresh())
            elif ty == "bool" and (neg := re.fullmatch(r"Not\((copy _\d+)\)", write[3])):
                arg, kind = atom(neg[1])
                if kind != ty:
                    return
                x = "%"+str(len(calls))
                calls.append(("Not", [arg]))
                targets.append(fresh())
                if widths is not None:
                    widths.append(([ty], ty))
            else:
                x, _ = atom(write[3])
            if not re.fullmatch(r"arg\d+\.\w+", key):
                return
            written.add(key)
            calls.append(("#store "+key, [x]))
            targets.append(None)
            continue
        if path and stmt.startswith("select "):
            head, delim, test = stmt.partition(" #")
            if not delim:
                return
            _, kind, mode, reg = head.split(" ", 3)
            guard = "#"+test
            x, ty = operand(mode+" "+reg)
            if kind == "number" and not re.fullmatch(r"u(?:8|16|32|64|128|size)", ty):
                return
            # Only the selected variant can expose its tuple payload.
            if kind not in ("enum", "number"):
                regs[f"({reg} as {kind})"] = x, "(payload)"
            calls.append((guard, [x]))
            targets.append(None)
            continue
        if path and stmt.startswith("sum "):
            _, tag, dst, reg = stmt.split(" ", 3)
            x, ty = operand("copy "+reg)
            if types[dst] != "isize" or dst in regs:
                return
            if m := re.fullmatch(r"(?:core::option::)?Option<(.+)>", ty):
                kind, variant, payload = "option", ("None", "Some")[int(tag)], m[1]
            elif m := re.fullmatch(r"(?:core::result::)?Result<([^,]+), ([^,]+)>", ty):
                kind, variant, payload = "result", ("Ok", "Err")[int(tag)], m[int(tag)+1]
            else:
                return
            if x == "arg0.glushkov" and x in written:
                targets.append(fresh())
                calls.append(("#load "+x, []))
                x = "%"+str(len(calls)-1)
            # The tag is dead on both edges. Expose only the selected payload.
            if variant != "None":
                regs[f"(({reg} as {variant}).0: {payload})"] = "%"+str(len(calls)), payload
            targets.append(dst)
            calls.append((f"#{kind} {tag}", [x]))
            continue
        if path and stmt.startswith(("equal ", "other ")):
            side, literal, arg = stmt.split(" ", 2)
            x, ty = operand(arg)
            if ty == "bool" and literal == "0":
                guard = "#when " + ("true" if side == "other" else "false")
            elif (re.fullmatch(r"u(?:8|16|32|64|128|size)|char", ty)
                  or literal == "0" and re.fullmatch(r"i(?:8|16|32|64|128|size)", ty)):
                guard = f"#case {side} {literal}"
            else:
                return
            calls.append((guard, [x]))
            targets.append(None)
            continue
        m = re.fullmatch(r"(_\d+) = (.*);", stmt)
        if not m or m[1] in regs or m[1] == "_1" and start == 2:
            return
        reg, rhs = m.groups()
        if box := re.fullmatch(r"#box (_\d+) (\d+) (\[u16; (?:12|192)\]) (_\d+)", rhs):
            if (tables.get("compcol") is not table or types[reg] != "*const "+box[3] or
                    types[box[1]] != "&lzma::engine::LzmaEncCore" or
                    types[box[4]] != "core::ptr::Unique<"+box[3]+">" or box[4] in regs):
                return
            value, _ = operand(f"copy ((*{box[1]}).{box[2]}: alloc::boxed::Box<{box[3]}>)")
            aliases.append((len(calls), reg, value))
            regs[reg] = "@"+reg, "&"+box[3]
            continue
        if promoted := re.fullmatch(r"const (.+)(::promoted\[\d+\]) as &\[(.+)\] \(PointerCoercion\(Unsize, Implicit\)\)", rhs):
            arr = promotion(promoted)
            if types[reg] != "&["+promoted[3]+"]":
                return
            if isinstance(arr, str) and re.fullmatch(r"(?:\w+::)*[A-Z_][A-Z_0-9]*", arr):
                ty = constants.get("array:"+arr.rsplit("::", 1)[-1])
                if not ty or not re.fullmatch(r"\["+re.escape(promoted[3])+r"; \d+\]", ty):
                    return
                if constants.get(sig.split("(", 1)[0][3:]+promoted[2]+":type") != "&"+ty:
                    return
                aliases.append((len(calls), reg, named_array(arr, ty)))
                regs[reg] = "@"+reg, types[reg]
                continue
            if (isinstance(arr, tuple) and len(arr) == 3 and arr[0].startswith("#repeat ") and
                    arr[2] == "&["+promoted[3]+"; "+arr[0].split()[1]+"]"):
                op = arr[0]
            elif isinstance(arr, tuple) and len(arr) == 2 and arr[0] == promoted[3]:
                op = "#array"
            else:
                return
            regs[reg] = "%"+str(len(calls)), types[reg]
            calls.append((op, arr[1]))
            targets.append(reg)
            if widths is not None:
                widths.append(([promoted[3]]*len(arr[1]), types[reg]))
            continue
        try:
            if unit := re.fullmatch(r"((?:\w+::)*\w+)(?:::(<.+>))?::(\w+)", rhs):
                owner, params, variant = unit.groups()
                ty = types[reg]
                if owner in ("Option", "core::option::Option") and params and variant == "None":
                    # Pretty-printed constructors may omit type qualifiers.
                    pattern = re.sub(r"(?<![\w:])([A-Z]\w*)(?![\w:])", r"(?:\\w+::)*\1", re.escape(params))
                    if not re.fullmatch("core::option::Option"+pattern, ty):
                        return
                    value = "$None"
                elif (not params and (ty == owner or ty.endswith("::"+owner)) and
                      lookup(table, ty) is lookup(table, owner) and
                      any(r[0] == variant and r[-1] == "unit" for r in lookup(table, ty))):
                    value = "$"+rhs
                else:
                    return
            else:
                value, ty = atom(rhs, reg)
                # A shared scalar load has the declared pointee type.
                if re.fullmatch(r"copy \(\*_\d+\)", rhs) and ty == "&"+types.get(reg, "") and re.fullmatch(
                        bindings.scalar+"|bool|char", ty[1:]):
                    ty = ty[1:]
            if value in written:
                if value == "arg0.eng" and rhs.startswith("&mut "):
                    if types[reg] != "&mut core::option::Option<alloc::boxed::Box<regex::Engine>>":
                        return
                elif not (rhs.startswith("copy ") and re.fullmatch(bindings.scalar+"|bool|char", ty)
                          and types[reg] == ty):
                    return
                regs[reg] = "%"+str(len(calls)), ty
                calls.append(("#load "+value, []))
                targets.append(reg)
                continue
            if (tables.get("binbun_x86") is table and rhs.startswith("<State as DerefMut>::")
                    and ty == "&mut generated::state::Fields"):
                regs[reg] = value, ty
            else:
                aliases.append((len(calls), reg, value))
                regs[reg] = "@"+reg, ty
            continue
        except KeyError:
            pass
        callback = item = field = None
        if (rhs == "const Result::<(), error::Error>::Err(error::Error::Unsupported)" and
                tables.get("compcol") is table and types[reg] == "core::result::Result<(), error::Error>"):
            name, args = "Err", "const Error::Unsupported"
        elif unit := re.fullmatch(r"const (?:core::result::)?Result::<([^,]+), ([^,]+)>::(Ok|Err)\(\(\)\)", rhs):
            # Match the constructor against its declared local. rustc may
            # shorten type paths in the initializer.
            if unit[1 if unit[3] == "Ok" else 2] != "()":
                return
            args = re.escape(f"<{unit[1]}, {unit[2]}>")
            args = re.sub(r"(?<![\w:])([A-Z]\w*)(?![\w:])", r"(?:\\w+::)*\1", args)
            if not re.fullmatch("core::result::Result"+args, types[reg]):
                return
            name, args = "#payload "+unit[3], "const ()"
        elif rhs.startswith("const ") and (tagged := sum_literal(rhs, types[reg], table)):
            name, args = "#payload "+tagged[0], "const "+tagged[1]
        elif fixed := re.fullmatch(r"copy (.+)\[(\d+) of (\d+)\]", rhs):
            base, index, bound = fixed.groups()
            _, ty = operand("copy "+base)
            size = re.fullmatch(r"\[(.+); (\d+)\]", ty.lstrip("&").removeprefix("mut "))
            # A mutable borrow could change the array before the projection.
            if ("&mut " in body or not size or size[1] != types[reg]
                    or not int(index) + 1 == int(bound) <= int(size[2])):
                return
            name, args = "#index checked", "copy "+base+", const "+index+"_usize"
        elif checked := re.fullmatch(r"#checked (\d+|slice)\(([^,]+), (.+?)\)(?: #field (\.\d+: .+))?", rhs):
            size, index, base, field = checked.groups()
            base = "copy "+base
            _, ty = operand(base)
            ty = ty.lstrip("&").removeprefix("mut ")
            if not re.fullmatch(r"\[.+\]", ty) or operand(index)[1] != "usize":
                return
            n = re.search(r"; (\d+)\]$", ty)
            if size != (n[1] if n else "slice") or not n and ";" in ty:
                return
            if field:
                # Represent a field load as a guarded whole element followed by a projection.
                element = ty[1:-1].removesuffix("; "+size)
                regs[reg] = "%"+str(len(calls)), element
                value, projected = operand(f"copy ({reg}{field})")
                if types[reg] not in (projected, "&"+projected):
                    return
                regs[reg] = value, types[reg]
            name, args = "#index checked", base+", "+index
        elif capture := re.fullmatch("("+site+r") \{ (.+) \}", rhs):
            callback = callback_value((capture[2], capture[3]))
            fields = [x.partition(": ") for x in capture[4].split(", ")]
            if not all(sep and key.isidentifier() for key, sep, _ in fields):
                return
            name = "#record @closure @body "+" ".join(key for key, _, _ in fields)
            args = ", ".join(v for _, _, v in fields)
        elif rhs.startswith("(") and rhs.endswith(")"):
            name, args = "#tuple", rhs[1:-1].removesuffix(",")
        elif record := re.fullmatch(r"([\w:]+?)(?:::<[^>]+>)? \{ (.+) \}", rhs):
            pairs = [x.partition(": ") for x in record[2].split(", ")]
            if any(not sep or not k.isidentifier() for k, sep, _ in pairs):
                return
            name = "#record "+record[1]+" "+" ".join(k for k, _, _ in pairs)
            args = ", ".join(v for _, _, v in pairs)
        elif repeat := re.fullmatch(r"\[(.+); (\d+)\]", rhs):
            name, args = "#repeat "+repeat[2], repeat[1]
        elif rhs.startswith("[") and rhs.endswith("]"):
            name, args = "#array", rhs[1:-1]
        elif cast := re.fullmatch(r"(.+) as ("+bindings.scalar+r"|char) \(IntToInt\)", rhs):
            name, args = "as_"+cast[2], cast[1]
        elif passed := re.fullmatch(r"(.+\bfn\([^{}]+ \{([^{}]+)\}>)\((.+), \2\)", rhs):
            name, target, args = passed.groups()
            # The generic argument and the supplied function item must agree.
            # Keep the resolved target inside the callee's full name in the trace.
            while generic := re.search(r"::<[^<>]*>", target):
                target = target[:generic.start()] + target[generic.end():]
            if conv := re.fullmatch(r"<(\w+) as From<\w+>>::from", target):
                target = conv[1]+"::from"
            elif method := re.fullmatch(r"core::(?:num|str)::<impl (\w+)>::(\w+)", passed[2]):
                target = method[1]+"::"+method[2]
            elif passed[2] in ("char::methods::<impl char>::is_control", "char::methods::<impl char>::is_whitespace"):
                target = "char::"+passed[2].split("::")[-1]
            elif target in ("Option::Some", "core::option::Option::Some", "core::mem::drop"):
                target = target.split("::")[-1]
            elif target in ("alloc::vec::Vec::new", "alloc::vec::Vec::as_slice"):
                target = target.removeprefix("alloc::vec::")
            elif (target == "decimal::BigDec::zero" and tables.get("rustbox_bc") is table and
                  lookup(table, "BigDec") is table.get("decimal::BigDec") and
                  "use decimal::*;" in (here.parents[1]/"applets/bc/src/lib.rs").read_text().splitlines()):
                target = "BigDec::zero"
            if not re.fullmatch(r"(?:\w+::)*\w+", target):
                return
            item = "$"+target
        elif invoked := re.fullmatch(r"(<dyn .+ as (?:core::ops::)?FnMut<\(.+\)>>::call_mut)\(((?:move|copy) _\d+, (?:move|copy) _\d+)\)", rhs):
            name, args = invoked.groups()
        elif call := re.fullmatch(r"((?:[^()]|\([^()]*\))+)\((.*)\)", rhs):
            name, args = call.groups()
        else:
            return
        index = re.fullmatch(r"<(\[.+\]|(?:alloc::vec::)?Vec<.+>) as (?:core::ops::)?"
                             r"Index(Mut)?<((?:(?:core::ops::)?Range(?:To|From)?<usize>)|usize)>>::index(_mut)?", name)
        if call_site := re.fullmatch(r"<(\{closure@[^}]+\}) as (?:core::ops::)?Fn<.+>>::call", name):
            ref = re.match(r"(?:move|copy) (_\d+), ", args)
            if not ref or types.get(ref[1]) != "&"+call_site[1]:
                return
        if index:
            if bool(index[2]) != bool(index[4]) or bool(index[2]) != types[reg].startswith("&mut "):
                return
            kind = index[3].split("::")[-1].split("<")[0]
            name = "#index "+("element" if kind == "usize" else kind)
        operands = []
        for token in re.split(r", (?=(?:move |copy |const |no_retag copy |&))", args) if args else []:
            # rustc may fold a single byte tuple or half-open range into an argument.
            if (prom := re.fullmatch(r"const (.+)(::promoted\[\d+\])", token)) and (
                    isinstance(v := promotion(prom), tuple) and len(v) == 3):
                op, vals, ty = v
                elem = "literal"
            elif one := re.fullmatch(r"const \((\d+)_u8,\)", token):
                if int(one[1]) > 255 or not name.endswith(" as Fn<(u8,)>>::call"):
                    return
                op, vals, ty, elem = "#tuple", [one[1]], "(u8,)", "u8"
            elif literal := re.fullmatch(r"const (?:core::ops::)?Range(To|From)?::<usize> \{\{ "
                                         r"(start: \d+_usize(?:, end: \d+_usize)?|end: \d+_usize) \}\}", token):
                suffix, record = literal.groups()
                keys, vals = zip(*re.findall(r"(start|end): (\d+)_usize", record))
                if keys != {None: ("start", "end"), "To": ("end",), "From": ("start",)}[suffix]:
                    return
                tag = "Range"+(suffix or "")
                op, ty, elem = "#record "+tag+" "+" ".join(keys), tag+"<usize>", "usize"
            elif name in ("compile_regex_locale", "compile_regex_icase") and (case := re.fullmatch(r"const ([A-Z]\w*)", token)):
                # rustc omits the enum name here. Check the imported declaration
                # and the position of its unit variant at the call boundary.
                module, path = {
                    ("compile_regex_locale", 3): ("compat", "rustbox_primitive_core::locale::LocaleKind"),
                    ("compile_regex_icase", 1): (sig.split("::")[0][3:], "rustbox_sedes::compat::RegexSyntax"),
                }[name, len(operands)]
                crate, owner = path.split("::", 1)
                ty = owner.split("::")[-1]
                if (table.get("$use"+module+"::/"+ty) != [[path]] or
                        not tables["rustbox_sedes"].get("$regexArg"+name) or
                        sum(row[0] == case[1] and row[-1] == "unit" for row in tables[crate][owner]) != 1):
                    return
                operands.append(("$"+ty+"::"+case[1], ty))
                continue
            else:
                operands.append(atom(token))
                continue
            operands.append(("%"+str(len(calls)), ty))
            calls.append((op, list(vals)))
            targets.append(fresh())
            if widths is not None:
                widths.append(([elem]*len(vals), ty))
        if operands and operands[0][0].startswith("#between "):
            if len(operands) != 2 or name != "core::ops::"+operands[0][1]:
                return
            name, _ = operands.pop(0)
        if item:
            operands.append((item, "fn"))
        if callback:
            operands.insert(0, callback)
        xs = [x for x, _ in operands]
        # A moved mutable argument retains its identity. The effect
        # trace supplies its current state and the actual method symbol.
        if (xs and any(k.startswith(xs[0]+".") for k in written)
                and operands[0][1].startswith("&mut ") and "::" in name
                and re.match(r"move _\d+(?:, |$)", args)):
            name = "#transfer "+name
        if name == "deflate::decoder::Decoder::slide" and xs[:1] == ["arg0"]:
            written.add("arg0.hist_end")
        if name == "Regex::build" and xs == ["arg0"] and tables.get("rustbox_sedes") is table:
            written.update(regex_fields)
        if name == "ReverseBitReader::<'_>::refill" and xs == ["arg0"] and tables.get("zrip_core") is table:
            written.update(bit_fields)
        if name in ("Div", "Rem"):
            if len(xs) != 2 or not re.fullmatch(bindings.scalar, types[reg]):
                return
            if not (xs[1].isdecimal() and int(xs[1]) > 0 or types[reg].startswith("u")
                    and ("#case other 0", xs[1:]) in calls):
                return
        if widths is not None:
            widths.append(([ty.lstrip("&").removeprefix("mut ") for _, ty in operands], types[reg]))
        if name.startswith("#try "):
            _, kind, *released = name.split()
            name = "#try "+kind+"".join(" "+regs[r][0] for r in released)
            continued[reg] = "%"+str(len(calls))
        elif not field:
            regs[reg] = "%"+str(len(calls)), types[reg]
        calls.append((name, xs))
        targets.append(reg)
    if "_0" not in regs and not sig.endswith(" -> () {"):
        return
    return calls, regs.get("_0", ("()", None))[0], aliases, targets


def primitive(op):
    m = re.fullmatch(r"<&?("+bindings.scalar+r") as (?:core::ops::)?(Add|Sub|BitAnd|BitOr)(?:<&?\1>)?>::(\w+)", op)
    return m[2] if m and m[2].lower() == m[3] else op


def callee(name, op):
    op = op.removeprefix("#transfer ")
    if name == "Add" and op == "<Instant as Add<Duration>>::add":
        return True
    if name == "Not" and op == "<&bool as Not>::not":
        return True
    if op.startswith("<") and primitive(op) == name:
        return True
    if op.startswith("#payload "):
        return name in ("Ok", "Err", "Some") and op == "#payload "+name
    if name == "#apply":
        m = re.fullmatch(r"<.+ as (?:core::ops::)?(Fn|FnMut|FnOnce)<\(.*\)>>::(\w+)", op)
        return m is not None and {"Fn": "call", "FnMut": "call_mut", "FnOnce": "call_once"}[m[1]] == m[2]
    if name == "#index":
        return op.startswith("#index ")
    if name == "#try":
        return op.split()[:2] in (["#try", "Option"], ["#try", "Result"])
    if name.startswith("#record ") and op.startswith("#record "):
        _, want, *keys = name.split()
        _, got, *fields = op.split()
        return keys == fields and (want == got or got.endswith("::"+want) or want.endswith("::"+got))
    if name.startswith("#") or op.startswith("#"):
        return name == op
    # Drop only balanced turbofish arguments for method resolution. Preserve
    # the full MIR path (including closure sites) in every generated claim.
    original = op
    while "::<" in op:
        i = op.index("::<")
        depth = 0
        for j in range(i+2, len(op)):
            depth += (op[j] == "<") - (op[j] == ">" and op[j-1] != "-")
            if not depth:
                op = op[:i] + op[j+1:]
                break
        else:
            return False
    op = re.sub(site, "{closure}", op)
    if name == op or bindings.action(name, op):
        return True
    if "::" in name:
        ty, method = name.rsplit("::", 1)
        if name in ("Sys::reference_stat", "Sys::timezone_bytes") and original == (
                f"primitives::attributes::<impl rustbox_sys::primitives::Sys>::{method}"):
            return True
        if original == {
            "Location::default": "<addr2line::Location<'_> as core::default::Default>::default",
            "FxMap::default": "<FxMap<(Vec<u8>, bool, bool), usize> as Default>::default",
            "Rc::from": "<Rc<[u8]> as From<alloc::vec::Vec<u8>>>::from",
        }.get(name):
            return True
        if original.endswith(f"::<impl {ty}>::{method}"):
            return True
        match = re.fullmatch(r"<((?:\w+::)*\w+) as [^()]+>::(\w+)", op)
        if match and method == match[2] and match[1].endswith("::"+ty):
            return True
    return False


def tuple_arity(fields):
    """Count top-level tuple fields, excluding commas inside callback types."""
    close = {"(": ")", "[": "]", "<": ">", "{": "}"}
    stack, count = [], 1
    for ch in fields.removesuffix(",").replace("->", ""):
        if ch in close:
            stack.append(close[ch])
        elif ch in ")]>}":
            if not stack or stack.pop() != ch:
                return
        elif ch == "," and not stack:
            count += 1
    if not stack:
        return count


def matches(spec, code):
    if isinstance(spec, list):
        return len(spec) == len(code) and all(s and c and matches(s, c) for s, c in zip(spec, code))
    want, result = spec
    got, out, aliases, _ = code
    if len(got) != len(want) or not all(callee(name, op) for (name, _), (op, _) in zip(want, got)):
        return False
    # Require a fresh range in both trees. Resolve its fields before packing
    # so a pack/get round trip is not an assumption of the bounds proof.
    for i, (op, args) in enumerate(got):
        if want[i][0] == "#apply":
            # Only direct calls with a fresh tuple (or the unit value).
            if len(args) != 2:
                return False
            if args[1] == "()":
                if "<()>>::call" not in op:
                    return False
            else:
                if not i or args[1] != f"%{i-1}" or got[i-1][0] != "#tuple":
                    return False
                fields = op.rsplit("<(", 1)[-1].split(")>>::")[0]
                count = len(got[i-1][1])
                if (not fields or fields.endswith(",") != (count == 1)
                        or tuple_arity(fields) != count):
                    return False
        elif op in ("#index element", "#index checked"):
            if len(args) != 2:
                return False
        elif op.startswith("#index "):
            kind = op.split()[1]
            if not i or len(args) != 2 or args[1] != f"%{i-1}" or want[i][1][1:] != args[1:]:
                return False
            fields = {"Range": ["start", "end"], "RangeFrom": ["start"], "RangeTo": ["end"]}[kind]
            for ops in [want, got]:
                name, bounds = ops[i-1]
                if name not in (f"#record {kind} " + " ".join(fields),
                                f"#record core::ops::{kind} " + " ".join(fields)) or len(bounds) != len(fields):
                    return False
    # Only #load may read back a stored field. Reject dependent
    # reads, including saved aliases, enclosing records and return operands.
    written = set()
    for i, (op, args) in enumerate([*want, ("return", [result])]):
        if i < len(got) and got[i][0].startswith("#transfer "):
            # A final call consumes the receiver. No later projections.
            if (i != len(want)-1 or result not in ("()", "true", "false", "%"+str(i)) or not args
                    or not any(k.startswith(args[0]+".") for k in written)):
                return False
            args = args[1:]
        if any(x == k or x.startswith(k+".") or k.startswith(x+".")
               for x in args for k in written):
            return False
        if op.startswith("#load ") and (op[6:] not in written or args):
            return False
        if op.startswith("#store "):
            written.add(op[7:])
        if op == "slide" and args[:1] == ["arg0"]:
            written.add("arg0.hist_end")
        if op == "build" and args == ["arg0"] and any(step[0] == "Regex::build" for step in got):
            written.update(regex_fields)
        if op == "refill" and got[i] == ("ReverseBitReader::<'_>::refill", ["arg0"]):
            written.update(bit_fields)
    env = {}

    def resolve(x):
        head, dot, tail = x.partition(".")
        return env.get(head, head)+dot+tail

    for _, reg, source in aliases:
        env["@"+reg] = resolve(source)
    return result == resolve(out) and all(args == list(map(resolve, xs)) for (_, args), (_, xs) in zip(want, got))


def owned(sig, body, result, table, tables):
    if result == "arg0.entries" and sig.endswith("(_1: ObjMap) -> Vec<(RcStr, V)> {"):
        if lookup(table, "ObjMap") == [["named entries index"]]:
            return "arg0.index", "(_1.1: core::option::Option<alloc::vec::Vec<u32>>)"
    if result == "arg0.answer" and sig.endswith(") -> DnsAnswer {"):
        if "_2: rustbox_primitive_core::dns::Record)" in sig:
            table = tables["rustbox_primitive_core"]
        elif "_2: Record)" not in sig:
            return
        if lookup(table, "Record") == [["named owner ttl answer"]]:
            return "arg0.owner", "(_2.0: alloc::vec::Vec<u8>)"
    arg = re.search(r"\{closure@[^}]+\}, _2: (.+)\) -> ", sig)
    if not arg or re.search(r"\bmove _2\b", body):
        return
    pair = re.fullmatch(r"\(([^,()]+), ([^,()]+)\)", arg[1])
    if pair and result in ("arg0.0", "arg0.1"):
        other = 1-int(result[-1])
        # Decide which sibling needs dropping from the signature, even if
        # the corresponding MIR edge is absent. Only accept known owners.
        owners = {"decimal::BigDec": "decimal::BigDec", "Fd": "Fd",
                  "PathBuf": "rustbox_init_abi::fs::PathBuf", "V": "value::V",
                  "RcStr": "value::RcStr", "alloc::string::String": "alloc::string::String",
                  "Option<BuildRoot>": "core::option::Option<stream::BuildRoot>"}
        if ty := owners.get(pair[other+1]):
            return f"arg0.{other}", f"(_2.{other}: {ty})"
    if arg[1] in ("alloc::vec::Vec<u8>", "alloc::string::String", "MatchState"):
        return "arg0", "_2"


def cleanup(graph, count):
    """Peel a common chain of drops backwards from the only return."""
    if not graph or graph[-1] != ["return;"]:
        return
    places = []
    for i in range(count):
        dest = f"bb{len(graph)-1}"
        edges = []
        for block in graph[:-1]:
            if not block or block[-1] == "return;":
                return
            if dest in block[-1]:
                m = re.fullmatch(r"drop\((.+)\) -> \[return: "+dest+r", unwind unreachable\];", block[-1])
                if not m:
                    return
                edges.append(m[1])
                block[-1] = f"goto -> {dest};"
        if len(set(edges)) != 1 or edges[0] in places:
            return
        places.append(edges[0])
        if i+1 < count:
            if graph[-2] != [f"goto -> {dest};"]:
                return
            graph.pop()
            graph[-1] = ["return;"]
    if not any(block[-1].startswith("drop(") for block in graph):
        return places[::-1]


def literal_values(text, table, claims):
    found = folded.local(text, table, claims)
    for name in ("H224", "H256", "H384", "H512"):
        full = "digest::"+name
        if table.get("$literal"+name) == [[full, ""]]:
            found["$"+name] = ("$"+full, "$"+full)
    return found


def variant(x, table):
    if m := re.fullmatch(r"\$(\w+)::(\w+)", x):
        aliases = {name for name, in table.get("$alias"+m[1], [])}
        if len(aliases) == 1 and not lookup(table, m[1]):
            full, = aliases
            ty = full.split("::")[-1]
            rows = table.get(full.removeprefix("crate::"))
            if full.startswith("crate::") and rows and rows is lookup(table, ty):
                if any(r[0] == m[2] and r[-1] == "unit" for r in rows):
                    return "$"+ty+"::"+m[2]
    return x


def selections(sig, graph, spec, table, tables):
    """Pair simple match arms by their scalar labels, before comparing the returned expressions."""
    if not graph or not graph[0] or not all(spec):
        raise KeyError(sig)
    # rustc folds a two-way tag test to a single comparison. Expand
    # only that complete body and keep the observed tag and polarity.
    if len(graph) == 1 and len(graph[0]) == 3 and graph[0][-1] == "return;":
        d, cmp, _ = graph[0]
        tag = re.fullmatch(r"_0 = (Eq|Ne)\(copy _2, const (\d+)_isize\);", cmp)
        if d == "_2 = discriminant(_1);" and tag and sig.endswith(" -> bool {"):
            yes, no = ("true", "false") if tag[1] == "Eq" else ("false", "true")
            graph = [[d, f"switchInt(move _2) -> [{tag[2]}: bb1, otherwise: bb2];"],
                     [f"_0 = const {yes};", "return;"], [f"_0 = const {no};", "return;"]]
    # Carry straight-line calls up to a scalar switch. Keep their original
    # order, and make any edge back into the prefix fail path validation.
    prefix, seen = [], set()
    n = 0
    while n not in seen and n < len(graph) and graph[n]:
        seen.add(n)
        *ops, end = graph[n]
        prefix.extend(ops)
        call = re.fullmatch(r"(_\d+ = .+) -> \[return: bb(\d+), unwind unreachable\];", end)
        if not call:
            break
        prefix.append(call[1]+";")
        n = int(call[2])
    else:
        raise KeyError(sig)
    graph = [None if i in seen else block for i, block in enumerate(graph)]
    switch = re.fullmatch(r"switchInt\(((?:copy|move) .+)\) -> \[((?:\d+: bb\d+, )+)otherwise: bb(\d+)\];", end)
    if not switch:
        raise KeyError(end)
    subject, raw, default = switch.groups()
    arms = re.findall(r"(\d+): bb(\d+), ", raw)
    tags = sorted(n for n, _ in arms)
    if len(set(tags)) != len(tags):
        raise KeyError(raw)
    enum, valid, payload = {}, set(), {}
    if prefix and "discriminant(" in prefix[-1]:
        discr = re.fullmatch(r"(_\d+) = discriminant\((.+)\);", prefix[-1])
        if not discr or subject != "move "+discr[1]:
            raise KeyError(subject)
        prefix.pop()
        reg = discr[2]
        subject = "copy "+reg
        # Use the same declared owner and slot resolution as the path interpreter.
        _, operand, _ = bindings.operands(sig, "", table, tables)
        _, ty = operand(subject)
        ty = ty.lstrip("&").removeprefix("mut ").split("<")[0]
        label_prefix = ty.split("::")[-1]+"::"
        layout = lookup(table, ty)
        for row in layout:
            if len(row) != 3:
                raise KeyError(ty)
            case, n, shape = row
            if not n.isdecimal() or n in valid:
                raise KeyError(case)
            valid.add(n)
            name = label_prefix+case
            if shape.startswith("tuple "):
                arity = len(shape.split())-1
                payload[n] = case
                name += "/"+str(arity)
            elif shape != "unit":
                raise KeyError(shape)
            enum[name] = n
        if not enum or not set(tags) <= valid:
            raise KeyError(tags)

    def label(xs):
        return "#default "+" ".join(sorted(xs))

    expected, numbers = [], []
    for ops, result in spec:
        if not ops:
            raise KeyError(sig)
        guard, xs = ops[0]
        if not guard.startswith("#select "):
            raise KeyError(guard)
        pat = guard[8:]
        if pat == "_":
            guard = label(numbers)
        else:
            if expected and expected[-1][0][0][0].startswith("#default "):
                raise KeyError("arm after wildcard")
            tag = enum[variant("$"+pat, table)[1:]] if enum else pat
            if not tag.isdecimal():
                raise KeyError(tag)
            if tag not in numbers:
                numbers.append(tag)
            guard = "#case equal "+tag
        expected.append(([(guard, xs), *ops[1:]], result))
    if tags != sorted(numbers):
        raise KeyError(tags)

    # One label can lead to several source paths through a nested if.
    labels = [ops[0][0] for ops, _ in expected]
    counts = Counter(labels)
    paths = {}
    if graph[int(default)] == ["unreachable;"]:
        if valid != set(tags):
            raise KeyError(default)
        seen.add(int(default))
    else:
        arms.append(("_", default))
    for tag, target in arms:
        guard = label(tags) if tag == "_" else "#case equal "+tag
        kind = "enum" if enum else "number"
        steps = [*prefix, "select "+payload.get(tag, kind)+" "+subject+" "+guard]
        branch = branches(graph, counts[guard], int(target), steps, seen)
        if not branch:
            raise KeyError(target)
        paths[guard] = iter(branch)
    if len(seen) != len(graph) or paths.keys() != counts.keys():
        raise KeyError(raw)
    return expected, [next(paths[label]) for label in labels]


def inline_constants(spec, claims, sig):
    """Evaluate only nonnegative literal operations, retaining their arithmetic obligations."""
    if isinstance(spec, list):
        return [inline_constants(s, claims, sig) for s in spec]
    ops, result = spec
    if any(op == "copy_from_slice" for op, _ in ops):
        return spec  # Mutable scratch buffers need an explicit reload.
    # Only by-value unsigned arguments can share a cast or a literal mask.
    first = 2 if closure.search(sig) else 1
    inputs = {f"arg{int(k)-first}" for k in re.findall(
        r"(?:^|, )_([1-9]\d*): u(?:8|32)(?=[,)])", sig.split("(", 1)[1])}
    pair = first == 2 and re.search(r"}, _2: usize\) -> ", sig)
    names, out, known = {}, [], {}
    for i, (op, args) in enumerate(ops):
        xs = [rename(names, x) for x in args]
        ref = f"%{i}"
        if m := re.fullmatch(r"as_([iu])(8|16|32|64|128|size)", op):
            width = 64 if m[2] == "size" else int(m[2])
            x, = xs
            if top := re.fullmatch(r"\$u(8|16|32|64|128)::MAX", x):
                x = str((1 << int(top[1])) - 1)
                claims.add(f"2^{top[1]} - 1 = {x}")
            if x.isdecimal() and int(x) < 1 << (width - (m[1] == "i")):
                claims.add(f"{x} < 2^{width - (m[1] == 'i')} ∧ {x} % 2^{width} = {x}")
                names[ref] = x
                continue
        if len(xs) == 2 and all(x.isdecimal() for x in xs):
            a, b = map(int, xs)
            if op in ("Add", "Mul", "BitOr") or (op == "Sub" and a >= b) or (op == "Shl" and b < 64):
                sym, n = {"Add": ("+", a+b), "Mul": ("*", a*b), "BitOr": ("|||", a|b),
                          "Sub": ("-", a-b), "Shl": ("<<<", a << b if b < 64 else None)}[op]
                if max(a, b, n) < 1 << 64:
                    claims.add(f"{a} {sym} {b} = {n} ∧ {n} < 2^64")
                    names[ref] = str(n)
                    continue
        key = op, tuple(xs)
        if key in known:
            names[ref] = known[key]
            continue
        names[ref] = f"%{len(out)}"
        if xs and xs[0] in inputs and ((op == "as_u32" and len(xs) == 1) or
                                        (op == "BitAnd" and len(xs) == 2 and xs[1].isdecimal())):
            known[key] = names[ref]
        if pair and op == "#tuple" and xs == ["arg0", "arg0"]:
            known[key] = names[ref]
        out.append((op, xs))
    return out, rename(names, result)


def unpack_tuple(spec):
    """Resolve immediate projections of local tuples made of constants or temporaries."""
    ops, result = spec
    names, fields, out = {}, {}, []

    def project(x):
        if x in fields:
            return fields[x]
        return rename(names, x)

    for i, (op, args) in enumerate(ops):
        xs = [project(x) for x in args]
        if op == "#tuple" and xs and all(re.fullmatch(r"%\d+|\d+|true|false|\$\w+::\w+", x) for x in xs):
            fields.update((f"%{i}.{j}", x) for j, x in enumerate(xs))
        else:
            names[f"%{i}"] = f"%{len(out)}"
            out.append((op, xs))
    return out, project(result)


def nonzero(spec):
    """On the success edge, each dynamic divisor must be nonzero."""
    if isinstance(spec, list):
        return [nonzero(s) for s in spec]
    ops, result = spec
    names, out = {}, []
    for i, (name, args) in enumerate(ops):
        xs = [rename(names, x) for x in args]
        if name in ("Div", "Rem") and not xs[1].isdecimal():
            out.append(("#case other 0", [xs[1]]))
        names[f"%{i}"] = f"%{len(out)}"
        out.append((name, xs))
    return out, rename(names, result)


def cases(spec, code, invert=False):
    """Normalize Eq/Ne/Not and the immediate guard. Match paths by guard sequence only."""
    def labels(ops):
        return tuple(op for op, _ in ops if op.startswith(("#when ", "#case ", "#option ", "#result ", "#default ")))

    def path(ops, result):
        names, out = {}, []

        i = 0
        while i < len(ops):
            op, args = ops[i]
            xs = [rename(names, x) for x in args]
            if invert and op == "Not" and i+1 < len(ops):
                branch, refs = ops[i+1]
                if branch in ("#when true", "#when false") and refs == [f"%{i}"]:
                    out.append(("#when false" if branch == "#when true" else "#when true", xs))
                    i += 2
                    continue
            if op in ("Eq", "Ne") and i+1 < len(ops):
                branch, refs = ops[i+1]
                literal = xs[1]
                if re.fullmatch(r"'[ -~]'", literal):
                    literal = str(ord(literal[1]))
                if literal.isdecimal() and branch.startswith("#when ") and refs == [f"%{i}"]:
                    side = "equal" if (op == "Eq") == (branch == "#when true") else "other"
                    out.append((f"#case {side} {literal}", xs[:1]))
                    i += 2
                    continue
            names[f"%{i}"] = f"%{len(out)}"
            out.append((op, xs))
            i += 1
        return out, rename(names, result)

    lookup = {labels(c[0]): c for c in code}
    norm = [path(*s) for s in spec]
    order = [labels(s[0]) for s in norm]
    if len(set(order)) != len(code) or len(lookup) != len(code):
        raise KeyError("ambiguous branches")
    return norm, [lookup[k] for k in order]


def decode_errors(spec, table):
    """Resolve constant DecodeError casts only in the decoder that defines the tags."""
    if isinstance(spec, list):
        return [decode_errors(path, table) for path in spec]
    if [row for row in table["error::DecodeError"] if row[0] == "Invalid"] != [["Invalid", "3", "unit"]]:
        raise ValueError("unexpected decoder error tag")
    ops, result = spec
    ids, out = {}, []
    for i, (name, xs) in enumerate(ops):
        args = [rename(ids, x) for x in xs]
        if name in ("as_u8", "as_u16") and args == ["$DecodeError::Invalid"]:
            value = "3"
        elif (name == "BitOr" and xs == ["32768", f"%{i-1}"] and
              ops[i-1] == ("as_u16", ["$DecodeError::Invalid"])):
            value = str(32768 | 3)
        else:
            value = "%"+str(len(out))
            out.append((name, args))
        ids["%"+str(i)] = value
    return out, rename(ids, result)


def codec_paths(spec, sig, table):
    """Resolve codec imports only within their own expanded modules."""
    if isinstance(spec, list):
        return [codec_paths(s, sig, table) for s in spec]
    if not (m := method.match(sig)):
        return spec
    module = m[1].removeprefix("engines/compcol/src/").removesuffix(".rs").removesuffix("/mod").replace("/", "::")

    def uses(name, path):
        scope, _, ident = name.rpartition("::")
        return table.get("$use"+scope+"::/"+ident) == [[path]]

    def value(x):
        if x.startswith("$Error::") and uses(module+"::Error", "crate::error::Error"):
            if any(tag == x[8:] and kind == "unit" for tag, _, kind in table["error::Error"]):
                return "$error::"+x[1:]
        if module == "deflate::encoder" and x in ("$FIXED_DIST_LENGTHS", "$FIXED_LIT_LENGTHS"):
            if uses(module+"::"+x[1:], "super::tables::"+x[1:]):
                return "$deflate::tables::"+x[1:]
        return x

    def resolve(op):
        if module == "gzip::full" and (m := re.fullmatch(r"deflate::(EncoderConfig|Encoder|Decoder)::(\w+)", op)):
            item = m[1].removesuffix("Config").lower()+"::"+m[1]
            if uses("deflate::"+m[1], item) and "deflate::"+item in table:
                return "deflate::"+item+"::"+m[2]
        if module == "xz" and op in ("Crc32::new", "Crc64::new"):
            name = op[:5]
            ty = "Crc32Ieee" if name == "Crc32" else "Crc64Xz"
            if uses("xz::"+name, "crc::"+name) and uses("xz::crc::"+name, "rustbox_primitive_core::crc::"+ty):
                return ty+"::new"
        if op.startswith("#record Decoder ") and module in ("xz", "lz4::frame"):
            return op.replace("Decoder", module+"::Decoder", 1)
        return op
    ops, ret = spec
    return [(resolve(name), list(map(value, args))) for name, args in ops], value(ret)


def declaration_names(spec, table, captures=None):
    """Place already evaluated operands into declaration order, without changing evaluation."""
    if not spec:
        return spec
    if isinstance(spec, list):
        return [declaration_names(s, table, captures) for s in spec]
    calls, result = spec

    ops = []
    for op, args in calls:
        if op.startswith("#record "):
            _, ty, *names = op.split()
            if ty == "@closure":
                rows = captures.get(frozenset(names), []) if captures else []
            else:
                rows = lookup(table, ty)
            if len(rows) == 1 and len(rows[0]) == 1:
                order = rows[0][0].split()
                if (order[:1] == ["named"] and len(names) == len(args) == len(set(names))
                        and sorted(names) == sorted(order[1:])):
                    values = dict(zip(names, args))
                    op = "#record "+ty+" "+" ".join(order[1:])
                    args = [values[k] for k in order[1:]]
        ops.append((op, [variant(x, table) for x in args]))
    return ops, variant(result, table)


def receiver(spec, files):
    # Files delegates these operations to its Sys field. Other operations,
    # e.g. metadata, require the complete wrapper.
    if isinstance(spec, list):
        return [receiver(s, files) for s in spec]
    ops, ret = spec
    calls = []
    for name, xs in ops:
        if name in {"close_fd", "write_fd", "lseek_set", "getuid", "getgid", "geteuid"} and xs and xs[0] in files:
            xs = [xs[0]+".sys", *xs[1:]]
        calls.append((name, xs))
    return calls, ret


def byte_aliases(spec, table, sig):
    """Require a unique expanded import and its spelling in the closure source."""
    if isinstance(spec, list):
        return [byte_aliases(path, table, sig) for path in spec]
    m = closure.search(sig)
    if not m:
        return spec

    def resolve(op):
        if name := re.fullmatch(r"u32_?(be|le)", op):
            paths = {p for p, in table.get("$alias"+op, [])}
            if len(paths) == 1:
                p, = paths
                prefix = "crate" if "_" in op else "rustbox_core"
                fn = "read_u32_"+name[1]
                if (p == prefix+"::byte_io::"+fn and
                        re.search(r"\b"+fn+" as "+op+r"\b", (here.parents[1]/m[1]).read_text())):
                    return fn
        return op
    ops, result = spec
    return [(resolve(op), args) for op, args in ops], result


def local_values(sig, table, values, spec, code):
    """Resolve module-relative constants before matching emitted paths."""
    head = sig[3:].split("(", 1)[0].split("::{closure#")[0]
    prefix, _, name = head.rpartition("::")
    prefix = prefix.partition("<impl at ")[0].rstrip(":")
    scopes = {mod for mod, in table.get("$scope"+name, [])
              if not prefix or ("::"+mod).endswith("::"+prefix+"::")}
    if len(scopes) != 1:
        return values
    scope, = scopes
    paths = code if isinstance(spec, list) else [code]
    emitted = {v for path in paths if path for _, _, v in path[2]}
    emitted.update(v for path in paths if path for _, xs in path[0] for v in xs)
    result = {}
    for x in emitted:
        if not x.startswith("$"):
            continue
        if x.startswith("$"+scope):
            short = x[len(scope)+1:]
            if sum(r[0] == x[1:] for r in table.get("$literal"+short, [])) == 1:
                result["$"+short] = x, x
        if m := re.fullmatch(r"\$((?:\w+::)+)(\w+)::(\w+)", x):
            mod, ty, label = m.groups()
            if (("::"+scope).endswith("::"+mod) and lookup(table, mod+ty) is table.get(scope+ty) and
                    any(r[0] == label and (r[-1] == "unit" or r[-1].startswith("tuple "))
                        for r in table.get(scope+ty, []))):
                result["$"+ty+"::"+label] = x, x
    for ops, ret in spec if isinstance(spec, list) else [spec]:
        for x in [ret, *(v for _, xs in ops for v in xs)]:
            if not re.fullmatch(r"\$[A-Z_][A-Z_0-9]*", x):
                continue
            local = folded.origin(table, scope, x[1:])
            if local and (pair := values.get("$"+local)):
                result.setdefault(x, pair)
    return values | result if result else values


def expand(spec, values, body):
    if not spec:
        return spec
    if isinstance(spec, list):
        return [expand(s, values, body) for s in spec]

    def resolve(x):
        if x == "255" and re.search(r"\bconst u8::MAX\b", body):
            return "$u8::MAX"
        if x == r'b"\0"' and r'const b"\x00"' in body:
            return r'b"\x00"'
        if x == "$usize::BITS":
            return "64"
        if x not in values:
            return x
        full, n = values[x]
        return full if re.search(r"\bconst "+re.escape(full[1:])+r"\b", body) else n

    ops, result = spec
    return [(op, list(map(resolve, xs))) for op, xs in ops], resolve(result)


def scope_rules():
    rows = (here/"scopes.tsv").read_text().splitlines()
    rules = {}
    for row in rows:
        crate, name, *plan = row.split("\t")
        if not plan or len(plan) % 2:
            raise ValueError(row)
        rules[crate, "fn "+name] = list(zip(plan[::2], plan[1::2]))
    if len(rows) != len(rules):
        raise ValueError("duplicate scope rule")
    return rules


def scoped(spec, trigger, owner):
    """Release a discarded result after N more operations or an owner at scope exit."""
    if isinstance(spec, list):
        return [scoped(s, trigger, owner) for s in spec]
    ops, result = spec
    name, nth = re.fullmatch(r"([^\[\]]+)(?:\[(\d+)\])?", trigger).groups()
    positions = [i for i, (op, _) in enumerate(ops) if op == name]
    if nth:
        positions = positions[int(nth):int(nth)+1]
    if not positions:
        return spec
    at = len(ops)
    old = owner == "old" and trigger.startswith("#store ")
    if old:
        at, = positions
        owner = trigger[7:]
    elif "@" in owner or not owner.startswith(("arg", "%")):
        i, = positions
        explicit, _, offset = owner.rpartition("@")
        if offset != "-1":
            at = i+1+int(offset)
        owner = explicit or f"%{i}"
    if not old and not positions[0] < at <= len(ops):
        raise ValueError((ops, trigger, at))
    ids = {f"%{j}": f"%{j+int(j >= at)}" for j in range(len(ops))}
    tail = [(name, [rename(ids, x) for x in args]) for name, args in ops[at:]]
    return ops[:at]+[("#drop", [owner])]+tail, rename(ids, result)


def cleanup_rules():
    # Each remaining column names an argument, source call or
    # record in release order. [n] selects call n, .n projects a field.
    rows = (here/"cleanup.tsv").read_text().splitlines()
    rules = {}
    for row in rows:
        crate, name, *owner = row.split("\t")
        if not owner or len(set(owner)) != len(owner):
            raise ValueError(row)
        rules[crate, "fn "+name] = owner
    if len(rules) != len(rows):
        raise ValueError("duplicate cleanup rule")
    return rules


def release_value(owner, ops):
    if re.fullmatch(r"arg\d+(?:\.\d+)?", owner):
        return owner
    call, dot, field = owner.partition(".")
    name, index = re.fullmatch(r"([^\[\]]+)(?:\[(\d+)\])?", call).groups()
    found = [i for i, (op, _) in enumerate(ops) if op == name]
    if index is None:
        i, = found
    else:
        i = found[int(index)]
    if any(name == "#try" for name, _ in ops[:i+1]):
        raise ValueError("possible exit before construction")
    return "%"+str(i)+dot+field


def test_cursor(sig, graph, layout):
    """The unary read must follow a successful cursor advance."""
    if layout != [["named program_name args pos locale sys"]]:
        raise ValueError(layout)
    pos, args = "((*_1).2: usize)", "no_retag copy ((*_1).1: &[&[u8]])"
    bump = f"{pos} = Add(copy {pos}, const 1_usize);"
    method = "TestEval::<'_, '_>::"
    arg = "_1: &mut TestEval<'_, '_>"
    result = "core::result::Result"
    if sig.endswith(f"::advance({arg}, _2: bool) -> {result}<(), i32> {{"):
        if graph == [[bump, "switchInt(copy _2) -> [0: bb5, otherwise: bb1];"],
                     [f"_4 = copy {pos};", f"_7 = {args};", "_5 = PtrMetadata(copy _7);",
                      "_3 = Ge(move _4, move _5);", "switchInt(move _3) -> [0: bb4, otherwise: bb2];"],
                     [f"_6 = {method}beyond(move _1) -> [return: bb3, unwind unreachable];"],
                     [f"_0 = {result}::<(), i32>::Err(move _6);", "goto -> bb6;"], ["goto -> bb5;"],
                     [f"_0 = const {result}::<(), i32>::Ok(());", "goto -> bb6;"], ["return;"]]:
            return "stepSpec"
    if sig.endswith(f"::unary_advance({arg}) -> {result}<&[u8], i32> {{"):
        paths = branches(graph, 1)
        if paths and checked_reads(paths[0][0]) == [
                f"_3 = {method}advance(copy _1, const true);", "_2 = #try Result(move _3);",
                f"_7 = copy {pos};", f"_10 = {args};", f"_11 = {args};",
                "_6 = #checked slice(copy _7, (*_11));", bump,
                f"_0 = {result}::<&[u8], i32>::Ok(copy _6);", "return;"]:
            return "unarySpec"
    raise ValueError(sig)


def discover(arch, files, out, checked, reader, typed=False, links=None, drops=None, literals=None, cursors=None, reductions=None):
    tables = declarations(out/(arch+".types"))
    if drops is None:
        drops = {}
    pending = []
    claims = set()
    if literals is None:
        literals = {}
    paths = set()
    sites, layouts = {}, {}
    rules = cleanup_rules()
    scopes = scope_rules()
    for f in files:
        text = f.read_text()
        if f.name.startswith("rustbox_sedes-"):
            for name, inputs in [("compile_regex_locale", "_3: bool, _4: LocaleKind"),
                                 ("compile_regex_icase", "_3: bool")]:
                prefix = f"fn {name}(_1: &[u8], _2: RegexSyntax, {inputs}) -> "
                if text.count("\n"+prefix) == 1 and tables[f.stem].get("$scope"+name) == [["compat::"]]:
                    tables[f.stem]["$regexArg"+name] = [["verified"]]
        constructed = {}
        for path, loc, fields in re.findall(" = "+site+r" \{ ([^\n]+) \};", text):
            constructed.setdefault((path, loc), []).append([x.partition(": ")[0] for x in fields.split(", ")])
        if f.name.startswith("binbun_x86-"):
            state, fields = (lookup(tables[f.stem], "generated::state::"+t)[0][0].split()[1:]
                             for t in ("State", "Fields"))
            if state[0] != "fields" or set(state) & set(fields):
                raise ValueError("ambiguous decoder projection")
        constants = promotions(text)
        constants.update(static_arrays(f, text))
        literals[f.name] = literal_values(text, tables[f.stem], claims)
        line, last = 1, 0
        for pos, sig, body in bodies(text):
            line += text.count("\n", last, pos)
            last = pos
            key = f.name, line, sig
            if m := closure.search(sig):
                paths.add(m[1])
                sites.setdefault((f.name, m.groups()), []).append(key)
                layouts[key] = [(int(i), name) for name, _, i, _ in bindings.captures(body)]
                extra = callback_fields(sig, body)
                if extra:
                    order = layouts[key]+[(i, name) for i, name, _ in extra.values()]
                    if not constructed.get(m.groups()) or any(sorted(order) != list(enumerate(names))
                                                               for names in constructed[m.groups()]):
                        continue
                    layouts[key] = order
            if key in checked:
                continue
            if (f.name.startswith("rustbox_primitives-") and sig.startswith("fn test_applet::<impl at ")
                    and re.search(r">::(?:unary_)?advance\(", sig)):
                layout = lookup(tables[f.stem], "ports::test_applet::TestEval")
                claim = test_cursor(sig, instructions(body), layout)
                if cursors is not None:
                    cursors[key] = "chain_cursor", claim
                continue
            if m := method.match(sig):
                paths.add(m[1])
            # The trace assumes enough constant-evaluation fuel. Only the compiler's
            # dedicated counter in a marked CTFE body is unobservable under that premise.
            if text.endswith("// MIR FOR CTFE\n", 0, pos):
                body = re.sub(r"^        ConstEvalCounter;\n", "", body, flags=re.M)
            pending.append((key, body, tables[f.stem], constants))
    folded.imports(files, tables, literals)
    # Only accept the short ABI names in the four sources with this glob.
    users = {"crates/rustbox-core/src/edit.rs", "crates/rustbox-core/src/symbols.rs",
             "applets/readelf/src/lib.rs", "applets/primitives/src/helpers.rs"}
    if any(not re.search(r"use elf::\{[^;]*\babi::\*", (here.parents[1]/p).read_text()) for p in users):
        raise ValueError("ELF ABI import")
    elf, = [literals[f.name] for f in files if f.name.startswith("elf-")]
    abi = {key: value for key, value in elf.items() if value[0] == "$abi::"+key[1:] and key.startswith(("$SHT_", "$DT_"))}
    folded.validate(arch, out, claims)
    spans = sources(reader, paths)
    tables = bindings.crate_layouts(tables)
    for key, body, table, constants in pending:
        sig = key[2]
        if spec := contract(sig, table, spans):
            try:
                if closure.search(sig) and layouts[key]:
                    spec = nested(spec, {"$"+name for _,name in layouts[key]})
                widths = []
                graph = instructions(body)
                owner = rules.get((key[0].rsplit("-", 1)[0], sig.split("(", 1)[0]))
                if owner:
                    slots = cleanup(graph, len(owner))
                    if not slots:
                        raise ValueError(("incomplete cleanup", sig))
                    regs, resolve, _ = bindings.operands(sig, body, table, tables)
                    places = ["@"+x if x.startswith("_") and x not in regs else resolve("move "+x)[0]
                              for x in slots]
                    drops[key] = owner, places
                selection = isinstance(spec, list) and spec[0] and any(
                    op.startswith("#select ") for op, _ in spec[0][0])
                if isinstance(spec, list):
                    if selection:
                        spec, paths = selections(sig, graph, spec, table, tables)
                    else:
                        paths = branches(graph, len(spec))
                    code = paths and [translate(sig, body, table, tables, spans, constants, path=p) for p in paths]
                elif owner:
                    paths = branches(graph, 1)
                    code = paths and translate(sig, body, table, tables, spans, constants, path=paths[0])
                elif slot := owned(sig, body, spec[1], table, tables):
                    paths = cleanup(graph, 1) == [slot[1]] and branches(graph, 1)
                    code = paths and translate(sig, body, table, tables, spans, constants, path=paths[0])
                    if paths == [[["return;"]]] and sig.endswith(" -> core::fmt::Error {"):
                        code = [], "$core::fmt::Error", [], []
                    if code:
                        _, resolve, _ = bindings.operands(sig, body, table, tables)
                        observed, _ = resolve("move "+slot[1])
                        if observed != slot[0]:
                            continue
                        drops[key] = observed
                elif any(op == "#try" for op, _ in spec[0]) or "assert(" in body:
                    paths = branches(graph, 1)
                    code = paths and translate(sig, body, table, tables, spans, constants, path=paths[0])
                else:
                    code = translate(sig, body, table, tables, spans, constants, widths)
            except (IndexError, KeyError):
                code = None
            if code and not matches(spec, code):
                values = literals[key[0]]
                if (m := closure.search(sig)) and m[1] in users:
                    values = abi | values
                if "rustbox_sys::primitives::Files<'_>" in sig+body:
                    regs, _, _ = bindings.operands(sig, body, table, tables)
                    owner = "rustbox_sys::primitives::Files"
                    names = {owner+"<'_>"}
                    if {row[0] for row in table.get("$importFiles", [])} == {owner} and not lookup(table, "Files"):
                        names.add("Files<'_>")
                    roots = {v for v, ty in regs.values() if ty.lstrip("&").removeprefix("mut ") in names}
                    spec = receiver(spec, roots)
                if key[0].startswith("rustbox_primitives-"):
                    if (sig.startswith("fn mounts::status::{closure#") and
                            table.get("$usemounts::/Cache") == [["rustbox_sys::paths::Cache"]] and
                            ["Default", "0", "unit"] in tables["rustbox_sys"].get("paths::Cache", [])):
                        values = values | {"$Cache::Default": ("$rustbox_sys::paths::Cache::Default",)*2}
                values = local_values(sig, table, values, spec, code)
                if (tables.get("binbun_x86") is table and
                        table.get("$scope"+sig[3:].split("(")[0]) == [["generated::dynamic::"]] and
                        table.get("$use/DecodeError") == [["error::DecodeError"]] and
                        table.get("$usegenerated::dynamic::/DecodeError") == [["crate::DecodeError"]]):
                    spec = decode_errors(spec, table)
                if tables.get("compcol") is table:
                    spec = codec_paths(spec, sig, table)
                spec = declaration_names(expand(spec, values, body), table)
                if not matches(spec, code):
                    spec = byte_aliases(spec, table, sig)
            if code and "assert(!move " in body and re.search(r" = (Div|Rem)\([^,]+, (copy|move) _", body):
                spec = nonzero(spec)
            if isinstance(spec, list) and code and all(code) and all(spec) and (not selection or not matches(spec, code)):
                try:
                    if any(name.startswith(("#case ", "#option ", "#result ")) for c in code for name, _ in c[0]):
                        spec, code = cases(spec, code)
                    if not matches(spec, code) and any(name == "Not" for s in spec for name, _ in s[0]):
                        spec, code = cases(spec, code, invert=True)
                except KeyError:
                    continue
            if rule := scopes.get((key[0].rsplit("-", 1)[0], sig.split("(", 1)[0])):
                for step in rule:
                    spec = scoped(spec, *step)
            if code and links is not None:
                refs = re.findall("(?:const ZeroSized: | = )"+site, body)
                if refs:
                    targets = [sites.get((key[0], ref), []) for ref in refs]
                    if any(len(t) != 1 for t in targets):
                        continue
                    captures = {}
                    # Check the caller's field order against the callee's projections.
                    for file, loc, fields in re.findall(" = "+site+r" \{ ([^\n]+) \};", body):
                        target, = sites[key[0], (file, loc)]
                        names = [x.partition(": ")[0] for x in fields.split(", ")]
                        ordered = sorted(layouts[target])
                        if ordered != list(enumerate(names)):
                            break
                        fields = ["@body", *(name for _, name in ordered)]
                        captures.setdefault(frozenset(fields), []).append(["named "+" ".join(fields)])
                    else:
                        links[key] = [t[0] for t in targets]
                    if key not in links:
                        continue
                    if captures and not matches(spec, code):
                        spec = declaration_names(spec, table, captures)
            if isinstance(spec, list) and code and all(spec) and key not in drops and not matches(spec, code):
                try:
                    spec = [unpack_tuple(s) for s in spec]
                except KeyError:
                    continue  # Whole tuple, nested field or invalid index.
            if code and key not in drops and not matches(spec, code) and (not isinstance(spec, list) or all(spec)):
                claims = set()
                reduced = inline_constants(spec, claims, sig)
                if matches(reduced, code):
                    spec = reduced
                    if claims and reductions is not None:
                        reductions[key] = claims
            yield (key, spec, code, widths) if typed else (key, spec, code)


# For each failing ? (numbered in source evaluation order), list the
# owners to release. Integers are zero-based source expression results.
def error_owners(hits):
    rules = {
        ("rustbox_sys", ">::thin_input"): {
            5: [3], (8, "member_name"): [5, 3], (8, "fd_path"): [6], 11: [8, 6]},
        ("rustbox_ar", "write_archive"): {2: ["arg1", "arg0"], 3: ["arg0", 1], 4: ["arg0", 2]},
        ("rustbox_awk", "407:1: 407:12>::run"): {2: [0], 7: ["%5.0"]},
        ("rustbox_fetch", "ed25519.rs:300:1: 300:15>::verify"): {i: ["arg1"] for i in (12, 15, 29)},
        ("rustbox_primitives", "fn interfaces"): {4: [0]},
        ("rustbox_primitives", "run_getconf"): {5: [3], 8: [3], 11: [8, 3], 15: [8, 3]},
        ("rustbox_sys", ">::new_password::{closure#0}"): {5: [3]},
        ("rustbox_compression", ">::set_dictionary"): {7: ["arg1"]},
        ("rustbox_sys", "listing.rs:226:1: 226:9>::start_search"): {6: [2]},
        ("rustbox_bc", ">::read_stdin_expr"): {5: [0], 9: [0]},
        ("rustbox_pkgconf", "simulation"): {4: [1]},
        ("rustbox_primitives", "break_lines"): {i: [0] for i in (6, 7, 9, 10)},
        ("rustbox_primitives", "system.rs:18:1: 18:16>::read"): {4: [2], 6: [2]},
        ("rustbox_primitives", "free::{closure#2}"): {8: [4]},
        ("rustbox_sys", "shred.rs:17:1: 17:10>::prepare"): {11: [9, 6, 3]},
        ("rustbox_sys", ">::zone_file"): {8: [5], 10: [5]},
        ("rustbox_sys", "rewrite.rs:332:1: 332:17>::pin"): {7: [5, 1, 0]},
        ("rustbox_sys", "fn disks"): {11: [9, 5]},
        ("rustbox_sys", "fn samples"): {7: [5, 2]},
        ("rustbox_archive", "fn collect_hint"): {4: [1]},
        ("rustbox_sys", "fn login_records"): {7: [4, 1]},
        ("rustbox_sys", "lib.rs:552:1: 552:20>::read"): {3: ["%1.1", "%1.0"]},
        ("rust_init", "ip"): {4: [0]},
        ("rustbox_awk", "io.rs:30:1: 30:11>::open"): {8: [6]},
        ("rustbox_primitives", "disk"): {5: [2]},
        ("rustbox_primitives", "findutils.rs:2716:1: 2716:11>::open"): {2: [0]},
        ("rustbox_primitives", "reports::attr"): {8: [4]},
        ("rustbox_primitives", "filter_input"): {3: [1]},
        ("rustbox_sys", "timeout.rs:256:1: 256:9>::spawn_search"): {5: [2]},
        ("rustbox_sys", "attributes.rs:271:1: 271:9>::named_read"): {3: [0]},
        ("rustbox_awk", "generated.rs:35:1: 35:15>::flush"): {4: ["arg2"]},
        ("rustbox_awk_syntax", "parse_pattern"): {5: [1], 7: [1], 9: [1]},
        ("rustbox_awk_syntax", "parse_ternary"): {5: [1], 7: [1], 9: [7, 1], 11: [7, 1]},
        ("rustbox_init_core", "entries::{closure#2}"): {
            8: [6], 11: [9, 6], 15: [13, 12, 9, 6], 20: [13, 12, 9, 6]},
        ("rustbox_jq", "filter.rs:1588:1: 1588:13>::run"): {3: [0]},
        ("rustbox_primitive_core", "try_alloc_zeroed"): {5: [2]},
        ("rustbox_primitive_core", "encode_dns_query"): {17: [3]},
        ("rustbox_primitives", "stat"): {i: [2] for i in (4, 7, *range(9, 48, 5), *range(12, 48, 5))},
        ("rustbox_primitives", "split.rs:220:1: 220:16>::complete"): {5: [3], 6: [4]},
        ("rustbox_sys", "files.rs:223:1: 223:19>::new"): {5: [3, 2, 1, 0]},
        ("rustbox_sys", "files.rs:223:1: 223:19>::output_tree"): {7: [5, 3, 4]},
        ("rustbox_sys", "process_more.rs:329:1: 329:11>::open"): {4: [1]},
        ("rustbox_sys", "signal_tree"): {3: [1]},
        ("rustbox_sys", "sample_proc"): {3: [1]},
        ("rustbox_sys", "check_input"): {1: ["arg0"]},
        ("rustbox_jq", "eval_sink::{closure#11}"): {4: ["arg0"]},
        ("rustbox_primitives", "fn visit"): {1: ["arg2"]},
        ("rustbox_sys", "rewrite.rs:332:1: 332:17>::pin::{closure#0}"): {6: ["%1.1"]},
        ("rustbox_sys", "split.rs:17:1: 17:12>::contexts"): {4: ["%2.0"]},
        ("rustbox_sys", "editor.rs:12:1: 12:12>::open"): {3: ["%1.1"], 6: [3, "%1.1"]},
        ("zrip_core", "parse_fse_table_description"): {2: [0]},
        ("zrip_core", "build_decode_table"): {2: [0]},
        ("zrip_core", "decode_4_streams"): {7: [2]},
        ("zrip_encode", "with_dict"): {3: ["arg1"]},
    }
    owners = {}
    for (crate, name), plan in rules.items():
        key, = [k for k in hits if k[0].startswith(crate+"-") and
                k[2].split("(", 1)[0].endswith(name)]
        owners[key] = plan
    return owners


vsib = re.compile(r"fn nt_(?:uisa_)?vsib\(_1: &mut State, _2: u16\) -> \(\) \{")


def live_fields(key):
    if key[0].startswith("binbun_x86-") and vsib.fullmatch(key[2]):
        return {"arg0."+k for k in ("sibscale", "rexx", "vexdest4", "sibindex")}
    # The decoder can set the error byte in either tail or part1.
    if key[0].startswith("binbun_x86-") and key[2].startswith("fn generic("):
        if key[2] != "fn generic(_1: &mut State) -> u16 {":
            raise ValueError(key)
        return {"arg0.error"}
    return ()


def theorem(spec, code, drop=None, errors=None, live=()):
    if isinstance(spec, list):
        cases, tactics = [], []
        for s, c in zip(spec, code):
            claim, tactic = theorem(s, c, drop, errors, live).rsplit(" := by ", 1)
            cases.append("(∀ "+claim.replace(" :\n", ",\n", 1)+")")
            tactics.append("by intros; "+tactic)
        return ": " + " ∧\n".join(cases) + " := by exact ⟨"+", ".join(tactics)+"⟩"
    want, result = spec
    calls, out, aliases, targets = code

    def value(x, mir):
        name, *fields = [x] if x.startswith(('"', "'", 'b"', 'closure')) else x.split(".")
        if name.startswith("@_"):
            v = ".reg "+name[2:]
        elif name.startswith("%"):
            n = int(name[1:])
            v = ".reg "+targets[n][1:] if mir else f"v{n}.2"
            if not mir and want[n][0] in ("#try", "#option 1", "#result 0", "#result 1"):
                v = f"_ok{n}"
        else:
            v = (".read " if mir else "read ")+quote(name)
        for field in fields:
            v = (".field" if mir else "get")+f" ({v}) {quote(field)}"
        return "("+v+")"

    # The LHS runs the emitted register assignments. The RHS is a
    # composition of source calls, with no register identifiers.
    instructions, source, events = [], [], []
    runner = "run"
    if drop:
        if isinstance(drop, tuple):
            owners, places = drop
            drop_refs = [release_value(x, want) for x in owners]
        else:
            drop_refs = places = [drop]
        runner = "execute ["+", ".join(value(x, True) for x in places)+"]"

    def release(state):
        events = []
        for ref in drop_refs:
            arg = value(ref, False)
            call = f'f {state} "drop" [{arg}]'
            events.append(f'("drop", [{arg}], {call})')
            state = f"({call}).1"
        return ", ".join(events)

    closing = []
    views = ""
    state, rewrites = "s", set()
    params, put, ty = "(put : S → String → V → S) ", "put", "S"
    for i in range(len(calls)+1):
        for at, reg, src in aliases:
            if at == i:
                if src in live:
                    params, put, ty = "", "storeField", "(String → V)"
                    instructions.append(f".reload {reg[1:]} (fun st => st {quote(src)})")
                else:
                    instructions.append(f".copy {reg[1:]} {value(src,True)}")
        if i == len(calls):
            break
        op, operands = calls[i]
        op = op.removeprefix("#transfer ")
        actual = ", ".join(value(x, True) for x in operands)
        src, xs = want[i]
        values = [f"({state} {quote(x)})" if x in live else value(x, False) for x in xs]
        args = ", ".join(values)
        if src in ("#try", "#index") or src.startswith(("#when ", "#case ", "#option ", "#result ", "#default ")):
            for e in events:
                source.append(f"prepend {e} (")
                closing.append(")")
            events.clear()
            if src.startswith(("#option ", "#result ")):
                kind = src.split()[0][1:]
                success = "#option 1" if kind == "option" else "#result 0"
                instructions.append(f".{kind} {targets[i][1:]} {str(op == success).lower()} {actual}")
                source.append(f'(match split "{kind.title()}" {args} with')
                if src == success:
                    source.append(f"| .error _ => none | .ok _ok{i} => (")
                    closing.append("))")
                else:
                    error = "_" if kind == "option" else f"_ok{i}"
                    source.append(f"| .error {error} => (")
                    closing.append(") | .ok _ => none)")
                continue
            if src.startswith("#default "):
                if not views:
                    views = "(num : V → Nat) "
                if len(op.split()) != len(src.split()):
                    raise ValueError("default label count")
                for tag, num in zip(op.split()[1:], src.split()[1:]):
                    instructions.append(f".caseOf num false {tag} {actual}")
                    source.append(f"if (num {args} == {num}) == false then (")
                    closing.append(") else none")
                continue
            if src.startswith("#case "):
                if not views:
                    views = "(num : V → Nat) "
                _, edge, tag = op.split()
                instructions.append(f".caseOf num {str(edge == 'equal').lower()} {tag} {actual}")
                _, choice, num = src.split()
                source.append(f"if (num {args} == {num}) == {str(choice == 'equal').lower()} then (")
                closing.append(") else none")
                continue
            if src == "#index":
                views = "(view : V → List V) (num : V → Nat) "

                def endpoints(ops, mir):
                    name, bounds = ops[i-1]
                    return {k: value(x, mir) for k, x in zip(name.split()[2:], bounds)}

                x, key = values
                if op in ("#index element", "#index checked"):
                    kind = ".element"
                    select = f"(view {x})[num {key}]?"
                    if op == "#index checked":
                        select = f"(if h : num {key} < (view {x}).length then some (view {x})[num {key}] else none)"
                        rewrites.add("← element_spec")
                else:
                    refs = endpoints(calls, True)
                    bounds = endpoints(want, False)
                    lo, hi = [f"(some {refs[k]})" if k in refs else "none" for k in ("start", "end")]
                    kind = f"(.range {lo} {hi})"
                    start = f"(num {bounds['start']})" if "start" in bounds else "0"
                    end = f"(num {bounds['end']})" if "end" in bounds else f"(view {x}).length"
                    select = f"((checkedSlice (view {x}) {start} {end}).map fun ys => pack (.array ys))"
                base, index = (value(x, True) for x in operands)
                instructions.append(f".index view num {targets[i][1:]} {base} {index} {kind}")
                source.append(f"(match {select} with "
                              f'| none => some ([("index.abort", [{args}], {state}, read "$bounds")], read "$bounds") '
                              f"| some y => (let v{i} := ({state}, y);")
                events.append(f'("index", [{args}], v{i})')
                closing.append("))")
                continue
            if src == "#try":
                _, kind, *released = op.split()
                extra = ""
                cleanup_events = ""
                plan = errors and errors.get(i, errors.get((i, want[i-1][0])))
                if released or plan:
                    if drop or not plan or len(released) != len(plan):
                        raise ValueError(("error cleanup", op, i))
                    extra = " ["+", ".join(value(x, True) for x in released)+"]"
                    prior = "z.1"
                    for owner in plan:
                        arg = value("%"+str(owner) if isinstance(owner, int) else owner, False)
                        done = f'f {prior} "drop" [{arg}]'
                        cleanup_events += f', ("drop", [{arg}], {done})'
                        prior = f"({done}).1"
                instructions.append(f".attempt {targets[i][1:]} {quote(kind)} {actual}{extra}")
                convert = quote(kind+"::from_residual")
                err = 'read "$None"' if kind == "Option" else "e"
                source.append(f"(match split {quote(kind)} {args} with "
                              f"| .error {'_' if kind == 'Option' else 'e'} => let z := f {state} {convert} [{err}]; "
                              f"some ([({convert}, [{err}], z){cleanup_events}{', '+release('z.1') if drop else ''}], z.2) "
                              f"| .ok _ok{i} => (")
                closing.append("))")
                continue
            instructions.append(f".guard {op.split()[1]} {actual}")
            source.append(f"if test {args} == {src.split()[1]} then (")
            closing.append(") else none")
            continue
        if src.startswith("#between "):
            _, closed, lo, hi = src.split()
            _, edge, start, stop = op.split()
            instructions.append(f".between integer boolean {targets[i][1:]} {edge} {start} {stop} {actual}")
            test = f"intervalSpec {closed} {lo} {hi} (integer {args})"
            source.append(f"let v{i} := ({state}, boolean ({test}));")
            rewrites.add("interval")
            continue
        if src.startswith("#load "):
            params, put, ty = "", "storeField", "(String → V)"
            key = quote(src.split()[1])
            instructions.append(f".reload {targets[i][1:]} (fun st => st {quote(op.split()[1])})")
            source.append(f"let v{i} := ({state}, {state} {key});")
            continue
        if src.startswith("#store "):
            key = quote(src.split()[1])
            params, put, ty = "", "storeField", "(String → V)"
            instructions.append(f".store {quote(op.split()[1])} {actual}")
            source.append(f"let v{i} := ((fun k => if k = {key} then {args} else {state} k), {args});")
            events.append(f"({key}, [{args}], v{i})")
            state = f"v{i}.1"
            rewrites.add("store_spec")
            continue
        if op.startswith("#payload "):
            tag = quote(("Option::" if op == "#payload Some" else "Result::")+op.split()[1])
            instructions.append(f'.build {targets[i][1:]} (.record {tag} ["0"]) [{actual}]')
            label = quote(("Option::" if src == "Some" else "Result::")+src)
            source.append(f'let v{i} := ({state}, pack (.record {label} [("0", {args})]));')
            continue
        if src.startswith(("#record ", "#repeat ")) or src == "#array":
            if src.startswith("#record "):
                _, name, *keys = op.split()
                shape = f".record {quote(name)} [{', '.join(map(quote, keys))}]"
                fields = ", ".join(f"({quote(k)}, {x})" for k, x in zip(src.split()[2:], values))
                aggregate = f".record {quote(name)} [{fields}]"
            elif src.startswith("#repeat "):
                shape = ".fill "+op.split()[1]
                aggregate = f".array (List.ofFn (fun _ : Fin {src.split()[1]} => {args}))"
            else:
                shape, aggregate = ".array", f".array [{args}]"
            instructions.append(f".build {targets[i][1:]} ({shape}) [{actual}]")
            # Even an unused scratch array or callback must match the MIR build.
            # Only give it a source binding on paths which read it.
            if src.startswith(("#repeat ", "#record @closure ")) and not drop and not errors:
                used = [result, *(x for _, operands in want[i+1:] for x in operands)]
                if not any(x.split(".", 1)[0] == f"%{i}" for x in used):
                    continue
            if src.startswith("#repeat "):
                rewrites.add("← repeat_values")
            source.append(f"let v{i} := ({state}, pack ({aggregate}));")
            continue
        if src == "#drop":
            op = "drop"
            instructions.append(f".discard {actual}")
        else:
            instructions.append(f".call {targets[i][1:]} {quote(op)} [{actual}]")
        source.append(f"let a{i} := [{args}]; let v{i} := f {state} {quote(op)} a{i};")
        events.append(f"({quote(op)}, a{i}, v{i})")
        state = f"v{i}.1"
    if drop:
        events.append(release(state))
    if "interval" in rewrites:
        views += "(integer : V → Int) (boolean : Bool → V) "
    prog = ",\n    ".join(instructions)
    expected = "\n    ".join(source)
    tactic = f"simp only [{', '.join(sorted(rewrites))}] <;> rfl" if rewrites else "rfl"
    return (f"(read : String → V) (get : V → String → V) (pack : Aggregate V → V) "
            f"{views}(test : V → Bool) (split : String → V → Except V V) {params}(s : {ty}) (f : {ty} → String → List V → {ty} × V) :\n"
            f"  {runner} read get pack test split {put} f {value(out,True)} (fun _ => none) s [\n    {prog}] =\n"
            f"  ({expected}\n    some ([{', '.join(events)}], {value(result,False)})"
            f"{''.join(reversed(closing))}) := by {tactic}")


def arithmetic(spec, code, widths):
    """Compare the raw result bits with the source formula in natural numbers."""
    ops = {"Div": "/", "Rem": "%", "Add": "+", "Sub": "-", "Mul": "*", "BitAnd": "&&&", "BitOr": "|||",
           "BitXor": "^^^", "Shl": "<<<", "Shr": ">>>",
           "Eq": "=", "Ne": "≠", "Ge": "≥", "Gt": ">", "Le": "≤", "Lt": "<"}
    if widths and len(code[0]) == len(widths)+1 and code[0][-1][0].startswith("#store "):
        code = code[0][:-1], code[0][-1][1][0], *code[2:]
        spec = spec[0][:-1], spec[0][-1][1][0]
    if not widths or not all(primitive(name) in ops or name.startswith("as_") for name, _ in code[0]):
        return
    inputs = {}

    def bits(t):
        if t in ("usize", "isize"):
            return 64
        if t == "char":
            return 32
        if re.fullmatch(bindings.scalar, t):
            return int(t[1:])
        raise KeyError(t)

    def side(calls, out, aliases, mir):
        env = {}
        for _, reg, origin in aliases:
            head, dot, tail = origin.partition(".")
            env["@"+reg] = env.get(head, head)+dot+tail

        def value(x, ty):
            head, dot, tail = x.partition(".")
            x = env.get(head, head)+dot+tail if head.startswith("@") else x
            if x.startswith("%"):
                return env[x]
            if x in ("true", "false"):
                return x
            if ty == "bool":
                return inputs.setdefault((x, "Bool"), "v"+str(len(inputs)))
            if ty == "constant" and x.startswith("$u") and x.endswith("::MAX"):
                ty = x[1:].split("::")[0]
                x = str(2**bits(ty)-1)
            w = bits(ty)
            if len(x) == 3 and x[0] == x[-1] == "'":
                x = str(ord(x[1]))
            if x.isdecimal():
                if int(x) >= 2**w:
                    raise KeyError(x)
                return f"(BitVec.ofNat {w} {x})" if mir else x
            name = inputs.setdefault((x, "BitVec "+str(w)), "v"+str(len(inputs)))
            return name if mir else name+".toNat"

        for i, ((op, args), (tys, result)) in enumerate(zip(calls, widths)):
            op = primitive(op)
            xs = [value(x, t) for x, t in zip(args, tys)]
            x = xs[0]
            if op.startswith("as_"):
                w = bits(result)
                if tys[0].startswith("i") and w > bits(tys[0]):
                    raise KeyError(op)
                e = f"(BitVec.setWidth {w} {x})" if mir else f"({x} % 2^{w})"
            else:
                y = xs[1]
                if op in ("Lt", "Gt", "Le", "Ge", "Shr", "Div", "Rem") and tys[0].startswith("i"):
                    raise KeyError(op)
                if op in ("Shl", "Shr"):
                    y = f"({y}{'.toNat' if mir else ''} % {bits(result)})"
                symbol = ops[op]
                if tys[0] == "bool":
                    symbol = {"BitOr": "||", "BitAnd": "&&"}.get(op, symbol)
                e = f"({x} {symbol} {y})"
                if op in bindings.relation.values():
                    e = f"(decide {e})"
                elif not mir and op in ("Add", "Sub", "Mul", "Shl"):
                    w = bits(result)
                    if op == "Sub":
                        e = f"(2^{w} - {y} + {x})"
                    e = f"({e} % 2^{w})"
            env["%"+str(i)] = e
        result = env[env[out] if out.startswith("@") else out]
        return result+".toNat" if mir and widths[-1][1] != "bool" else result

    try:
        lhs = side(*code[:3], True)
        rhs = side(*spec, [], False)
    except KeyError:
        return
    # A final store can advance a cursor independently of the returned value.
    used = set(re.findall(r"\bv\d+\b", lhs+" "+rhs))
    params = " ".join(f"({v} : {ty})" for (_, ty), v in inputs.items() if v in used)
    return f"{params} : {lhs} = {rhs} := by\n  bit_formula"


def linked(candidates, links, checked):
    """Accept a callback only after its own certificate, excluding cycles."""
    ready = set(checked)
    while True:
        new = {k for k in candidates if k not in ready and all(x in ready for x in links.get(k, ()))}
        if not new:
            return ready
        ready.update(new)


def deadlines(candidates, hits):
    # Connect stopDeadline to the interval and to the ABI's clock arithmetic.
    names = {"request_stop_service", "request_restart_service", "poll_conditions"}
    for name in names:
        key, = [k for k in hits if k[0].startswith("rust_init-") and
                "::"+name+"::{closure#" in k[2] and k[2].endswith(" -> Instant {")]
        expected = [("Instant::now", []), ("Duration::from_secs", ["7"]),
                    ("<Instant as Add<Duration>>::add", ["%0", "%1"])]
        if candidates[key][1][:2] != (expected, "%2"):
            raise ValueError(key)
    add, = [k for k in hits if k[0].startswith("rustbox_init_abi-") and
            k[2].endswith("::add(_1: Instant, _2: Duration) -> Instant {")]
    if candidates[add][0] != ([("as_nanos", ["arg1"]), ("as_i128", ["%0"]),
                               ("saturating_add", ["arg0.0", "%1"]), ("Instant", ["%2"])], "%3"):
        raise ValueError(add)


def spawn_failure(candidates, hits):
    key, = [k for k in hits if k[0].startswith("rust_init-") and
            k[2].endswith("::record_spawn_failure(_1: &mut RunningService) -> () {")]
    branches = []
    for ops, result in candidates[key][0]:
        values = {"arg0.config.oneshot": "once", "arg0.manually_stopped": "stopped"}
        tests = []
        for i, (name, args) in enumerate(ops[:-1]):
            if name == "is_none" and args == ["arg0.config.socket"]:
                values[f"%{i}"] = "!socket"
            elif name == "Eq" and args == ["arg0.config.restart", '"always"']:
                values[f"%{i}"] = "always"
            elif name in ("#when true", "#when false"):
                x, = args
                tests.append(f"({values[x]} == {name.split()[1]})")
            elif i != len(ops)-2 or (name, args) != ("schedule_retry", ["arg0", "false"]):
                raise ValueError((name, args))
        state, (tag,) = ops[-1]
        if result != "()" or state != "#store arg0.state" or not tests:
            raise ValueError(key)
        retry = str(ops[-2][0] == "schedule_retry").lower()
        start = {"$ServiceState::Starting": "true", "$ServiceState::Failed": "false"}[tag]
        branches.append(f"if {' && '.join(tests)} then [({retry}, {start})] else []")
    return ("∀ once socket always stopped : Bool,\n"
            "  let restart := always && !(once || socket || stopped)\n"
            "  (" + ") ++\n  (".join(branches) + ") = [(restart, restart)] := by decide +kernel")


def block_reads(candidates, hits):
    invoke = "<F as FnMut<(u64, &mut [u8])>>::call_mut"
    names = ["fn blkid_superblocks::read_buf(_1: &mut F, _2: u64, _3: &mut [u8]) -> usize {",
             "fn read_vec(_1: &mut F, _2: u64, _3: usize) -> Option<Vec<u8>> {"]
    for i, sig in enumerate(names):
        k, = [k for k in hits if k[0].startswith("rustbox_primitive_core-") and k[2] == sig]
        spec, code, _ = candidates[k]
        ops = [("alloc::vec::from_elem", ["0", "arg2"]) if i else ("fill", ["arg2", "0"]),
               ("#tuple", ["arg1", "%0" if i else "arg2"]), ("#apply", ["arg0", "%1"])]
        if i:
            ops.extend([("Ge", ["%2", "arg2"]), ("then_some", ["%3", "%0"])])
        if spec != (ops, f"%{len(ops)-1}") or code[0][2][0] != invoke:
            raise ValueError(k)


def quotient_rules(arch, out, candidates, hits):
    # Require each independently specified arithmetic rule to match the full
    # source trace, including branch conditions and every returned operand.
    def size(k):
        return ([("Div", ["arg0", k]), ("Add", ["arg0", "%0"]), ("Add", ["%1", "16"])], "%2")

    nonzero = [("#case other 0", ["arg1"]), ("Rem", ["arg0", "arg1"])]
    rules = {
        ("compcol", "compress_bound"): ("sizeEstimate", 1, size("255")),
        ("zrip_core", "stream_bound"): ("sizeEstimate", 2, size("2")),
        ("rustbox_primitive_core", "wc_tab_advance"): ("tabs", 2, ([
            ("Rem", ["arg0", "8"]), ("Sub", ["8", "%0"]), ("Add", ["arg0", "%1"])], "%2")),
        ("rustbox_primitive_core", "hms_utc"): ("dayParts", 1, ([
            ("rem_euclid", ["arg0", "86400"]), ("as_u32", ["%0"]), ("Div", ["%1", "3600"]),
            ("as_u8", ["%2"]), ("Rem", ["%1", "3600"]), ("Div", ["%4", "60"]),
            ("as_u8", ["%5"]), ("Rem", ["%1", "60"]), ("as_u8", ["%7"]),
            ("#tuple", ["%3", "%6", "%8"])], "%9")),
        ("rustbox_primitive_core", "shred_round_up"): ("blockCeiling", 1, [
            (nonzero+[("#case other 0", ["%1"]), ("Sub", ["arg1", "%1"]),
                      ("saturating_add", ["arg0", "%3"])], "%4"),
            (nonzero+[("#case equal 0", ["%1"])], "arg0"), ([("#case equal 0", ["arg1"])], "arg0")]),
    }
    with (out/(arch+"-quotients.tsv")).open("w") as rows:
        print("mir", "line", "trace", "rule", sep="\t", file=rows)
        for (crate, fn), (rule, count, expected) in rules.items():
            sig = {"blockCeiling": "(_1: u64, _2: u64) -> u64 {", "dayParts": "(_1: i64) -> (u8, u8, u8) {"}
            signature = "fn "+fn+sig.get(rule, "(_1: usize) -> usize {")
            keys = [k for k in hits if k[0].startswith(crate+"-") and k[2] == signature]
            if len(keys) != count or any(candidates[k][0] != expected for k in keys):
                raise ValueError((fn, keys))
            for k in keys:
                print(*k[:2], hits[k][1], rule, sep="\t", file=rows)


def base_rules(candidates, hits):
    # baseIndex, sizePoint and tailParts. Each field is a byte in State or Fields.
    def check(fn, expected):
        keys = [k for k in hits if k[0].startswith("binbun_x86-") and
                k[2].partition("(")[0].removeprefix("fn ").split("::")[-1] == fn]
        if len(keys) != 1 or candidates[keys[0]][0] != expected:
            raise ValueError((fn, keys))

    def emit(op, *args):
        ops.append((op, list(args)))
        return "%"+str(len(ops)-1)

    for fn, fields in {
        "r5_b": "rexb4 rexb rm", "r5_bx": "rexx rexb rm",
        "nt_modrm16": "mod_ rm", "nt_modrm32": "mod_ rm",
        "nt_vsib_base": "mod_ rexb sibbase", "nt_uisa_vsib_base": "mod_ rexb rexb4 sibbase",
        "nt_sib_base0": "mod_ rexb rexb4 sibbase", "nt_modrm64alt32": "mod_ rexb rexb4 rm",
    }.items():
        ops, index = [], None
        table = fn.startswith("nt_")
        for field, shift in zip(fields.split(), [5, 4, 3, 0][-len(fields.split()):]):
            part = emit("BitAnd", "arg0."+field, "3" if field == "mod_" else "1" if shift else "7")
            if table:
                part = emit("u32::from", part)
            if shift:
                part = emit("Shl", part, str(shift))
            index = emit("BitOr", index, part) if index else part
        if table:
            slot = emit("#index", "$"+fn.upper()+"_TAB", emit("as_usize", index))
            emit("run_modrm16_32" if fields == "mod_ rm" else "run_base_tab", "arg0", slot)
            check(fn, (ops, "()"))
        else:
            check(fn, (ops, emit("u16::from", index)))
    ops = []
    point = emit("usize::from", "arg0.mode")
    for flag in ("osz", "asz", "rexw"):
        point = emit("Add", emit("Mul", point, "2"), emit("usize::from", "arg0."+flag))
    check("size_point", (ops, point))
    check("mode64", ([("Eq", ["arg0.mode", "2"])], "%0"))
    front = [("BitAnd", ["arg1", "3"]), ("modrm", ["arg0", "arg0.buf", "%0"]),
             ("sib", ["arg0", "arg0.buf"]), ("Shr", ["arg1", "8"]),
             ("displacement", ["arg0", "arg0.buf", "%3"]), ("Shr", ["arg1", "2"]),
             ("BitAnd", ["%5", "63"]), ("immediate", ["arg0", "arg0.buf", "%6"])]
    check("tail", [(front+[("#case other 2", ["arg0.vexvalid"])], "()"),
                   (front+[("#case equal 2", ["arg0.vexvalid"]), ("late_evex", ["arg0"])], "()")])


def store_rules(candidates, hits):
    """Bind field transition theorems to the checked guards and effects."""
    def require(crate, sig, paths):
        keys = [k for k in hits if k[0].startswith(crate+"-") and sig in k[2]]
        if len(keys) != 1 or candidates[keys[0]][0] != paths:
            raise ValueError(("field transition", crate, sig, keys))

    for extra in ("", "uisa_"):
        name = "nt_"+extra+"vsib"
        guard = ("Le", ["arg0.sibscale", "3"])
        ops = [guard, ("#when true", ["%0"]), (name+"_base", ["arg0"])]
        if extra:
            ops += [("BitAnd", ["arg0.vexdest4", "1"]), ("Shl", ["%3", "4"])]
        n = len(ops)
        ops += [("BitAnd", ["arg0.rexx", "1"]), ("Shl", [f"%{n}", "3"])]
        if extra:
            ops.append(("BitOr", ["%4", "%6"]))
        n = len(ops)
        ops += [("BitAnd", ["arg0.sibindex", "7"]), ("BitOr", [f"%{n-1}", f"%{n}"]),
                ("u16::from", [f"%{n+1}"]), ("Add", ["arg1", f"%{n+2}"]),
                ("#store arg0.index", [f"%{n+3}"]), ("Shl", ["1", "arg0.sibscale"]),
                ("#store arg0.scale", [f"%{n+5}"])]
        require("binbun_x86", "fn "+name+"(", [
            ([guard, ("#when false", ["%0"]), ("#store arg0.error", ["3"])], "()"), (ops, "()")])

    tab = "arg0.opts.tabwidth"
    width = [("#when false", ["arg3"])]
    require("rustbox_primitives", "::compute_width(_1: &BreakArgs", [
        (width+[("#option 0", ["arg1.before_tab"])], "arg1.after_tab"),
        (width+[("#option 1", ["arg1.before_tab"]), ("Add", ["%1", "arg2"]),
                ("#case other 0", [tab]), ("Div", ["%2", tab]), ("Add", ["%4", "1"]),
                ("Mul", ["%5", tab]), ("Add", ["arg1.after_tab", "%6"]), ("Sub", ["%7", "arg2"])], "%8"),
        ([("#when true", ["arg3"])], "0")])
    dist = [("Sub", ["arg0", "1"]), ("Lt", ["%0", "256"])]
    codes = "$deflate::encoder::DIST_CODE"
    require("compcol", "fn dist_code(", [
        (dist+[("#when false", ["%1"]), ("Shr", ["%0", "7"]), ("Add", ["256", "%3"]),
               ("BitAnd", ["%4", "511"]), ("#index", [codes, "%5"]), ("as_usize", ["%6"])], "%7"),
        (dist+[("#when true", ["%1"]), ("BitAnd", ["%0", "511"]),
               ("#index", [codes, "%3"]), ("as_usize", ["%4"])], "%5")])

    for crate, method, first, field, err in (
            ("rustbox_flex", "::pop(_1: &mut pattern::Parser", "split_first", "s",
             ("ok_or", ["%0", '"incomplete scanner pattern"'])),
            ("rustbox_readelf", "::take(_1: &mut Cur", "split_at_checked", "0",
             ("ok_or_else", ["%0", r'closure0"!bad\t\"truncated DWARF section\"\t=%0"']))):
        key = "arg0."+field
        require(crate, method, ([(first, [key] if field == "s" else [key, "arg1"]), err,
                ("#try", ["%1"]), ("#store "+key, ["%2.1"]), ("Ok", ["%2.0"])], "%4"))

    require("rust_init", "::process_pending_restarts::{closure#0}(", ([
        ("retry_in_ms", ["arg0.2", "$now"]), ("Some", ["0"]), ("Eq", ["%0", "%1"])], "%2"))
    for mode, flag in (("streaming", "false"), ("contiguous", "true")):
        tests = [("Some", ["true" if mode == "streaming" else "false"]), ("Eq", ["arg0.contiguous", "%0"])]
        if mode == "streaming":
            require("compcol", "::is_contiguous(_1: &OutputMode)", (tests.copy(), "%1"))
        else:
            tests.extend([("Gt", ["arg2", "arg1"]), ("Ne", ["arg2", "arg0.written"])])
        failures, path = [], tests[:1]
        for test in tests[1:]:
            path.append(test)
            guard = ["%"+str(len(path)-1)]
            failures.append((path+[("#when true", guard), ("Err", ["$Error::Unsupported"])], "%"+str(len(path)+1)))
            path.append(("#when false", guard))
        success = path+[("Some", [flag]), ("#store arg0.contiguous", ["%"+str(len(path))]), ("Ok", ["()"])]
        require("compcol", "::enter_"+mode+"(_1: &mut OutputMode", [(success, "%"+str(len(success)-1)), *reversed(failures)])

    # Low four REX bits, from most to least significant.
    rex = [("#store arg0.rex", ["1"])]
    for shift, field in zip(range(3, -1, -1), "wrxb"):
        if shift:
            rex.append(("Shr", ["arg1", str(shift)]))
        rex.append(("BitAnd", ["%"+str(len(rex)-1) if shift else "arg1", "1"]))
        rex.append(("#store arg0.rex"+field, ["%"+str(len(rex)-1)]))
    require("binbun_x86", "::set_rex(_1: &mut State", (rex, "()"))

    short = [("Lt", ["arg1", "128"])]
    long = short+[("#when false", ["%0"]), ("Lt", ["arg1", "32512"])]
    require("zrip_encode", "fn write_seq_count(", [
        (long+[("#when false", ["%2"]), ("push", ["arg0", "$u8::MAX"]), ("Sub", ["arg1", "32512"]),
               ("as_u8", ["%5"]), ("push", ["arg0", "%6"]), ("Shr", ["%5", "8"]),
               ("as_u8", ["%8"]), ("push", ["arg0", "%9"])], "()"),
        (long+[("#when true", ["%2"]), ("Shr", ["arg1", "8"]), ("Add", ["%4", "128"]),
               ("as_u8", ["%5"]), ("push", ["arg0", "%6"]), ("as_u8", ["arg1"]), ("push", ["arg0", "%8"])], "()"),
        (short+[("#when true", ["%0"]), ("as_u8", ["arg1"]), ("push", ["arg0", "%2"])], "()")])

    plus = [("strip_prefix", ["arg0", 'b"+"'])]
    minus = plus+[("#option 0", ["%0"]), ("strip_prefix", ["arg0", 'b"-"'])]
    require("rustbox_primitives", "fn parse_cmp_prefix(", [
        (minus+[("#option 0", ["%2"]), ("#tuple", ["$CmpKind::Eq", "arg0"])], "%4"),
        (minus+[("#option 1", ["%2"]), ("#tuple", ["$CmpKind::Lt", "%3"])], "%4"),
        (plus+[("#option 1", ["%0"]), ("#tuple", ["$CmpKind::Gt", "%1"])], "%2")])

    paths = []
    for width, prefix in (("%3", [("#case other 0", ["arg1"]), ("leading_zeros", ["arg1"]),
                                  ("Sub", ["64", "%1"]), ("as_usize", ["%2"])]),
                          ("0", [("#case equal 0", ["arg1"])])):
        def ref(n):
            return "%"+str(len(prefix)+n)
        mul = prefix+[("Add", [width, "1"]), ("as_u64", [ref(0)]), ("as_u64", ["arg0"]),
                      ("checked_mul", [ref(1), ref(2)])]
        paths.append((mul+[("#option 0", [ref(3)])], "$usize::MAX"))
        paths.append((mul+[("#option 1", [ref(3)]), ("Div", [ref(4), "8"]), ("Rem", [ref(4), "8"]),
                           ("Ne", [ref(6), "0"]), ("u64::from", [ref(7)]), ("Add", [ref(5), ref(8)]),
                           ("usize::try_from", [ref(9)]), ("unwrap_or", [ref(10), "$usize::MAX"])], ref(11)))
    require("rustbox_primitive_core", "fn randperm_bound(", paths)

    search = [("#record @closure @body self name",
               [r'closure1"!get\t$self\targ0\t!cmp\t%0\t$name\t=%1"', "arg0", "arg1"]),
              ("binary_search_by", ["arg0.ids", "%0"])]
    require("rust_init", "::intern(_1: &mut NameTable", [
        (search+[("#result 0", ["%1"]), ("#index", ["arg0.ids", "%2"])], "%3"),
        (search+[("#result 1", ["%1"]), ("len", ["arg0.pool"]), ("ServiceId", ["%3"]),
                 ("String::from", ["arg1"]), ("push", ["arg0.pool", "%5"]),
                 ("insert", ["arg0.ids", "%2", "%4"])], "%4")])
    table = "arg0.diversions"
    search = [("binary_search_by_key", [table, "arg1", 'closure1"=arg0.0"'])]
    require("rustbox_primitives", "::diversion_mut(", [
        (search+[("#result 0", ["%0"]), ("#index", [table, "%1"])], "%2.1"),
        (search+[("#result 1", ["%0"]), ("Vec::new", []), ("#tuple", ["arg1", "%2"]),
                 ("insert", [table, "%1", "%3"]), ("#index", [table, "%1"])], "%5.1")])

    offset = [("usize::try_from", ["arg0"])]
    read = offset+[("#result 0", ["%0"]), ("len", ["$buf"]), ("Ge", ["%1", "%2"])]
    require("rustbox_primitives", "fn classify_buffer::{closure#1}(", [
        (read+[("#when false", ["%3"]), ("len", ["$buf"]), ("Sub", ["%5", "%1"]),
               ("len", ["arg1"]), ("min", ["%6", "%7"]), ("#record RangeTo end", ["%8"]),
               ("#index", ["arg1", "%9"]), ("Add", ["%1", "%8"]),
               ("#record Range start end", ["%1", "%11"]), ("#index", ["$buf", "%12"]),
               ("copy_from_slice", ["%10", "%13"])], "%8"),
        (read+[("#when true", ["%3"])], "0"), (offset+[("#result 1", ["%0"])], "0")])

    require("zrip_encode", "fn apply_options(", [
        ([("#option 0", ["arg1.window_log"])], "()"),
        ([("#option 1", ["arg1.window_log"]), ("clamp", ["%0", "10", "27"]),
          ("#store arg0.window_log", ["%1"])], "()")])
    word = [("#index", ["arg1", str(i)]) for i in range(4)]
    word += [("#array", ["%0", "%1", "%2", "%3"]), ("u32::from_le_bytes", ["%4"])]
    compare = word+[("#option 1", ["arg0.hasher"]), ("finish", ["%6"]), ("BitAnd", ["%7", "4294967295"]),
                    ("as_u32", ["%8"]), ("Ne", ["%9", "%5"])]
    require("zrip_decode", "::verify_checksum(_1: &FrameState", [
        (word+[("#option 0", ["arg0.hasher"]), ("Ok", ["()"])], "%7"),
        (compare+[("#when false", ["%10"]), ("Ok", ["()"])], "%12"),
        (compare+[("#when true", ["%10"]),
                  ("#record DecompressError::ChecksumMismatch expected got", ["%5", "%9"]),
                  ("Err", ["%12"])], "%13")])

    idle = [("#when false", ["arg0.1.started"])]
    wait = idle+[("#option 1", ["arg0.1.cooldown"]), ("duration_since", ["$now", "%1.0"]),
                 ("saturating_sub", ["%1.1", "%2"]), ("is_zero", ["%3"])]
    def listen(n):
        return [("as_str", ["arg0.0"]), ("as_raw_fd", ["arg0.1.listener"]),
                ("#tuple", [f"%{n}", f"%{n+1}"]), ("#apply", ["$add", f"%{n+2}"])]
    require("rust_init", "::prepare_poll::{closure#0}(", [
        (idle+[("#option 0", ["arg0.1.cooldown"])]+listen(2), "$None"),
        (wait+[("#when false", ["%4"]), ("rustbox_init_core::poll_millis", ["%3"]), ("Some", ["%6"])], "%7"),
        (wait+[("#when true", ["%4"])]+listen(6), "$None"),
        ([("#when true", ["arg0.1.started"])], "$None")])

    search = [("binary_search", ["arg0", "arg1"])]
    for crate in ("rustbox_sys", "rustbox_init_core"):
        require(crate, "fn set_insert(", [
            (search+[("#result 0", ["%0"]), ("#drop", ["arg1"])], "false"),
            (search+[("#result 1", ["%0"]), ("insert", ["arg0", "%1", "arg1"])], "true")])

    zero = [("is_zero", ["arg0"])]
    estimate = zero+[("#when false", ["%0"]), ("bit_len", ["arg0.mag"]), ("as_u128", ["%2"]),
                     ("Sub", ["%3", "1"]), ("Mul", ["%4", "1292913986"]), ("Shr", ["%5", "32"]),
                     ("as_usize", ["%6"]), ("Mul", ["%3", "1292913987"]), ("Shr", ["%8", "32"]),
                     ("as_usize", ["%9"]), ("Eq", ["%7", "%10"])]
    compare = estimate+[("#when false", ["%11"]), ("BigUint::pow10", ["%10"]),
                        ("cmp_num", ["arg0.mag", "%13"]), ("is_lt", ["%14"])]
    paths = [(compare+[("#when "+test, ["%15"]), ("#drop", ["%13"]), ("Add", [slot, "1"]),
                       ("max", ["%18", "arg0.scale"])], "%19")
             for test, slot in (("false", "%10"), ("true", "%7"))]
    paths += [(estimate+[("#when true", ["%11"]), ("Add", ["%7", "1"]),
                         ("max", ["%13", "arg0.scale"])], "%14"),
              (zero+[("#when true", ["%0"]), ("max", ["arg0.scale", "1"])], "%2")]
    require("rustbox_bc", "::total_digits(_1: &decimal::BigDec", paths)

    get = [("get_mut", ["arg0.macros", "arg1"])]
    pop = get+[("#option 1", ["%0"]), ("pop", ["%1"]), ("#drop", ["%2"]), ("is_empty", ["%1"])]
    require("rustbox_primitives", "::popdef(_1: &mut M4State", [
        (get+[("#option 0", ["%0"])], "()"),
        (pop+[("#when false", ["%4"])], "()"),
        (pop+[("#when true", ["%4"]), ("remove", ["arg0.macros", "arg1"]), ("#drop", ["%6"])], "()")])

    prefix = [("starts_with", ["arg1", 'b"+"'])]
    bare = prefix+[("#when false", ["%0"])]
    def replace_opt(n):
        return [("#drop", ["arg0.optstr"]), ("#store arg0.optstr", [f"%{n}"])]
    require("rustbox_primitives", "fn set_optstr(", [
        (bare+[("#when false", ["arg0.posixly_correct"]), ("to_vec", ["arg1"])]+replace_opt(3), "()"),
        (bare+[("#when true", ["arg0.posixly_correct"]), ("to_vec", ['b"+"']),
               ("extend_from_slice", ["%3", "arg1"])]+replace_opt(3), "()"),
        (prefix+[("#when true", ["%0"]), ("to_vec", ["arg1"])]+replace_opt(2), "()")])
    greedy = ("encode_chunk_body", ["arg0", "arg1", "arg2", "false"])
    compare = [("#case other 0", ["arg2.opt_window"]),
               ("encode_chunk_body", ["arg0", "arg1", "arg2", "true"]), greedy,
               ("len", ["%2"]), ("len", ["%1"]), ("Lt", ["%3", "%4"])]
    require("compcol", "fn encode_lzma_chunk(", [
        (compare+[("#when false", ["%5"]), ("#drop", ["%2"])], "%1"),
        (compare+[("#when true", ["%5"]), ("#drop", ["%1"])], "%2"),
        ([("#case equal 0", ["arg2.opt_window"]), greedy], "%1")])

    for method_name, count, cap, error in (
        ("record_entry", "cur_entries", "max_entries", "TooManyEntries"),
        ("enter_nesting", "cur_nesting", "max_nesting", "NestingTooDeep")):
        place = "arg0."+count
        step = [("checked_add", [place, "1"]), ("ok_or", ["%0", "$LimitError::ArithmeticOverflow"]),
                ("#try", ["%1"]), ("Gt", ["%2", "arg0."+cap])]
        require("rustbox_primitive_core", ">::"+method_name+"(", [
            (step+[("#when false", ["%3"]), ("#store "+place, ["%2"]), ("Ok", ["()"])], "%6"),
            (step+[("#when true", ["%3"]), ("Err", ["$LimitError::"+error])], "%5")])

    io = []
    for i, field in enumerate(("total_in_bytes", "total_out_bytes")):
        place = "arg0."+field
        io.extend([("checked_add", [place, f"arg{i+1}"]),
                   ("ok_or", [f"%{4*i}", "$LimitError::ArithmeticOverflow"]),
                   ("#try", [f"%{4*i+1}"]), ("#store "+place, [f"%{4*i+2}"])])
    enabled = io+[("Gt", ["arg0.max_expansion_ratio", "0"])]
    large = enabled+[("#when true", ["%8"]), ("#load arg0.total_out_bytes", []), ("Gt", ["%10", "1048576"])]
    ratio = large+[("#when true", ["%11"]), ("#load arg0.total_in_bytes", []), ("max", ["%13", "1"]),
                   ("as_u64", ["arg0.max_expansion_ratio"]), ("saturating_mul", ["%14", "%15"]),
                   ("#load arg0.total_out_bytes", []), ("Gt", ["%17", "%16"])]
    require("rustbox_primitive_core", ">::record_io_and_check_ratio(",
            [(p+[("#when false", [f"%{n}"]), ("Ok", ["()"])], f"%{n+2}")
             for p, n in ((enabled, 8), (large, 11), (ratio, 18))]+[
                (ratio+[("#when true", ["%18"]), ("Err", ["$LimitError::ExpansionRatioExceeded"])], "%20")])

    for crate, sig, pred in (
        ("rustbox_pkgconf", "fn requirements::{closure#1}::{closure#0}::{closure#1}(", "$op"),
        ("rustbox_primitives", ">::slice::{closure#1}(_1: &mut {closure@applets/primitives/src/uniq.rs:", "$blank")):
        require(crate, sig, ([("#tuple", ["arg0"]), ("#apply", [pred, "%0"]), ("Not", ["%1"])], "%2"))

    append = [("len", ["arg1"]), ("saturating_sub", ["%0", "arg0.win_cap"]),
              ("#record RangeFrom start", ["%1"]), ("#index", ["arg1", "%2"]), ("len", ["%3"]),
              ("Add", ["arg0.hist_end", "%4"]), ("Add", ["arg0.win_cap", "arg0.area"]), ("Gt", ["%5", "%6"])]
    load = ("#load arg0.hist_end", [])
    require("compcol", ">::push_history(_1: &mut deflate::decoder::Decoder", [
        (append+[("#when false", ["%7"]), ("Add", ["arg0.hist_end", "%4"]),
                 ("#record Range start end", ["arg0.hist_end", "%9"]), ("#index", ["arg0.window", "%10"]),
                 ("copy_from_slice", ["%11", "%3"]), ("Add", ["arg0.hist_end", "%4"]),
                 ("#store arg0.hist_end", ["%13"])], "()"),
        (append+[("#when true", ["%7"]), ("Sub", ["arg0.win_cap", "%4"]), ("slide", ["arg0", "%9"]),
                 load, load, ("Add", ["%12", "%4"]), ("#record Range start end", ["%11", "%13"]),
                 ("#index", ["arg0.window", "%14"]), ("copy_from_slice", ["%15", "%3"]),
                 load, ("Add", ["%17", "%4"]), ("#store arg0.hist_end", ["%18"])], "()")])

    require("binbun_x86", "fn nt_dfv_parser(", ([
        ("BitAnd", ["arg0.vexdest210", "7"]), ("Shl", ["%0", "1"]), ("BitAnd", ["arg0.vexdest3", "1"]),
        ("BitOr", ["%1", "%2"]), ("Shr", ["%3", "1"]), ("BitAnd", ["%3", "1"]),
        ("Shl", ["%5", "3"]), ("BitOr", ["%4", "%6"]), ("#store arg0.dfv", ["%7"])], "()"))
    sib, = [candidates[k][0] for k in hits if k[0].startswith("binbun_x86-") and ">::sib(" in k[2]]
    fields = [("byte_at", ["arg1", "arg0.pos"]), ("Shr", ["%3", "6"]), ("#store arg0.sibscale", ["%4"]),
              ("Shr", ["%3", "3"]), ("BitAnd", ["%6", "7"]), ("#store arg0.sibindex", ["%7"]),
              ("BitAnd", ["%3", "7"]), ("#store arg0.sibbase", ["%9"]),
              ("Add", ["arg0.pos", "1"]), ("#store arg0.pos", ["%11"])]
    if (len(sib) != 5 or any(ops[3:13] != fields for ops, _ in sib[:3]) or
            any(op.startswith("#store ") for ops, _ in sib[3:] for op, _ in ops)):
        raise ValueError("decoder byte split")

    short = [("len", ["arg0"]), ("Lt", ["%0", "3"])]
    header = short + [("#when false", ["%1"]), *(("#index", ["arg0", i]) for i in "012"),
        ("#array", ["%3", "%4", "%5", "0"]), ("u32::from_le_bytes", ["%6"]),
        ("BitAnd", ["%7", "1"]), ("Ne", ["%8", "0"]), ("Shr", ["%7", "1"]),
        ("BitAnd", ["%10", "3"]), ("Shr", ["%7", "3"])]
    variants = [(header + [("#case equal "+str(i), ["%11"]),
        ("#record BlockHeader last_block block_type block_size", ["%9", "$BlockType::"+kind, "%12"]),
        ("Ok", ["%14"])], "%15") for i, kind in enumerate(("Raw", "Rle", "Compressed"))]
    require("zrip_core", "fn parse_block_header(", variants + [
        (header + [("#default 0 1 2", ["%11"]), ("Err", ["$DecompressError::BadBlockType"])], "%14"),
        (short + [("#when true", ["%1"]), ("Err", ["$DecompressError::InputExhausted"])], "%3")])

    # Link each clamped DEFLATE level to the row checked in deflateLevel.
    levels = (here / "chains.lean.in").read_text().split("def deflateLevels :", 1)[1].split("theorem deflateLevel", 1)[0]
    rows = re.findall(r"\((\d+),(\d+),(\d+),(true|false),(\d+)\)", levels)
    if len(rows) != 9:
        raise ValueError("DEFLATE level table")
    require("compcol", ">::from_level(_1: u8) -> LevelParams", [
        ([("clamp", ["arg0", "1", "9"]), ("#case equal "+str(i) if i < 9 else "#default 1 2 3 4 5 6 7 8", ["%0"]),
          ("#record LevelParams max_chain nice_match good_match use_lazy max_lazy", list(row))], "%2")
        for i, row in enumerate(rows, 1)])

    # Both dispatches must check the offset before slicing for Glushkov.
    dispatch, = [candidates[k][0] for k in hits if k[0].startswith("rustbox_sedes-")
                 and ">::exec(_1: &mut Regex," in k[2]]
    for cold in (False, True):
        prefix = [("is_none", ["arg0.eng"]), ("#when "+str(cold).lower(), ["%0"])]
        branches = [ops for ops, _ in dispatch if ops[:2] == prefix]
        if len(branches) != 6 or any((("build", ["arg0"]) in ops) != cold for ops in branches):
            raise ValueError("regex initialization")
        for name, n in zip(("pre_len", "glushkov", "eng"), (5, 3, 2)):
            if sum(ops.count(("#load arg0."+name, [])) for ops in branches) != cold*n:
                raise ValueError("regex reload")
        offset = 10 if cold else 7
        before = [("len", ["arg1"]), ("Le", ["arg2", f"%{offset}"])]
        for ok in (True, False):
            suffix = before+[("#when "+str(ok).lower(), [f"%{offset+1}"])]
            if ok:
                suffix += [("#record RangeFrom start", ["arg2"]), ("#index", ["arg1", f"%{offset+3}"]),
                           ("matches", [f"%{offset-1}", f"%{offset+4}"])]
            if [r for ops, r in dispatch if ops in branches and ops[-len(suffix):] == suffix] != [
                    f"%{offset+5}" if ok else "false"]:
                raise ValueError("regex suffix")

    # Derive the lane name from the vector width, element width and instruction class.
    for name in ("arr_mult", "three_same_arr", "shift_arr", "vec_arr"):
        raw = name == "arr_mult"
        tags = {str(i if name in ("arr_mult", "three_same_arr") else 8 << i): i for i in range(4)}
        layouts = []
        for tag in sorted(tags):
            i = tags[tag]
            for edge, bits in (("equal", 64), ("other", 128)):
                ops = [("#case equal "+tag, ["arg0"]), ("#case "+edge+" 0", ["arg1"])]
                lane = f"$VectorArrangement::V{bits // (8 << i)}{'BHSD'[i]}"
                if raw or bits == 8 << i:
                    layouts.append((ops, lane if raw else "$None"))
                else:
                    layouts.append((ops+[("Some", [lane])], "%2"))
        layouts.append(([("#default "+" ".join(sorted(tags)), ["arg0"])],
                        "$VectorArrangement::V2D" if raw else "$None"))
        require("fARM64", "fn "+name+"(", layouts)

    require("compcol", "fn hc_hash4(", ([
        ("u32::from_le_bytes", ["arg0"]), ("wrapping_mul", ["%0", "2654435761"]),
        ("Shr", ["%1", "17"]), ("as_usize", ["%2"])], "%3"))
    parts = []
    for start in (0, 4):
        i = len(parts)
        parts.extend(("#index", ["arg0", str(j)]) for j in range(start, start+4))
        parts.extend([("#array", [f"%{j}" for j in range(i, i+4)]), ("u32::from_be_bytes", [f"%{i+4}"])])
    timestamps = []
    for early in (True, False):
        ops = parts+[("Ge", ["%5", "2147483648"]), ("#when "+str(not early).lower(), ["%12"]),
                     ("u64::from", ["%5"])]
        if early:
            ops.append(("Add", ["%14", "4294967296"]))
        i = len(ops)
        ops.extend([("i128::from", [f"%{i-1}"]), ("i128::from", ["2208988800"]),
                    ("Sub", [f"%{i}", f"%{i+1}"]), ("u64::from", ["%11"]),
                    ("Mul", [f"%{i+3}", "1000000"]), ("Shr", [f"%{i+4}", "32"]),
                    ("i128::from", [f"%{i+5}"]), ("Mul", [f"%{i+2}", "1000000"]),
                    ("Add", [f"%{i+7}", f"%{i+6}"])])
        timestamps.append((ops, f"%{i+8}"))
    require("rustbox_primitives", "fn ntp_wire_us(", timestamps)

    fields = [("Ge", ["arg0", "225"]), ("#when false", ["%0"]), ("as_u32", ["arg0"]),
              ("Rem", ["%2", "9"]), ("Div", ["%2", "9"]), ("Rem", ["%4", "5"]),
              ("Div", ["%4", "5"]), ("Add", ["%3", "%5"]), ("Gt", ["%7", "4"])]
    corrupt = ("Err", ["$error::Error::Corrupt"])
    require("compcol", ">::parse(_1: u8) -> Result<Props,", [
        (fields+[("#when false", ["%8"]), ("#record Props lc lp pb", ["%3", "%5", "%6"]),
                 ("Ok", ["%10"])], "%11"),
        (fields+[("#when true", ["%8"]), corrupt], "%10"),
        ([fields[0], ("#when true", ["%0"]), corrupt], "%2")])

    header = []
    valid = []
    for j, value in enumerate((31, 139, 8, 0)):
        valid.append(("#index", ["arg0.header_bytes", str(j)]))
        if j == 3:
            valid.append(("BitAnd", ["%6", "224"]))
        i = len(valid)
        error = "BadHeader" if j < 2 else "Unsupported"
        header.append((valid+[(f"#case other {value}", [f"%{i-1}"]),
                               ("poison", ["arg0", "$error::Error::"+error]),
                               ("Err", [f"%{i+1}"])], f"%{i+2}"))
        valid.append((f"#case equal {value}", [f"%{i-1}"]))
    header.append((valid+[("#store arg0.flg", ["%6"]), ("Ok", ["()"])], "%10"))
    require("compcol", ">::validate_fixed_header(", header[::-1])
    enc, = [candidates[k][0] for k in hits if k[0].startswith("compcol-") and
            ">::with_config(_1: deflate::encoder::EncoderConfig) -> deflate::encoder::Encoder" in k[2]]
    ops, result = enc
    if (ops[:6] != [("clamp", ["arg0.mem_level", "1", "9"]), ("min", ["arg0.level", "9"]),
                    ("Vec::with_capacity", ["65536"]), ("as_u32", ["%0"]), ("Add", ["%3", "7"]),
                    ("MatchFinder::with_hash_bits", ["arg0.max_distance", "%4"])]
            or ops[11:14] != [("as_usize", ["%0"]), ("Add", ["%11", "6"]), ("Shl", ["1", "%12"])]
            or result != "%23" or not ops[23][0].startswith("#record Encoder ")):
        raise ValueError("DEFLATE configuration")
    fields = dict(zip(ops[23][0].split()[2:], ops[23][1]))
    if fields["block_size"] != "%13" or fields["window"] != "%2":
        raise ValueError("DEFLATE sizing")

    require("rustbox_primitives", "fn advance_indent(", [
        ([("#case other 9", ["arg1"]), ("Add", ["arg0", "1"])], "%1"),
        ([("#case equal 9", ["arg1"]), ("#case other 0", ["arg2"]), ("Div", ["arg0", "arg2"]),
          ("Add", ["%2", "1"]), ("Mul", ["%3", "arg2"])], "%4")])
    for i, d in enumerate(("$elapsed", "$sum"), 6):
        require("rustbox_primitives", f"fn vm_report::{{closure#{i}}}(", ([
            ("Mul", ["100", "arg0"]), ("Div", [d, "2"]), ("Add", ["%0", "%1"]),
            ("#case other 0", [d]), ("Div", ["%2", d])], "%4"))
    require("rustbox_primitives", ">::block::{closure#1}(_1: &{closure@applets/primitives/src/od.rs", ([
        ("as_u128", ["$total"]), ("as_u128", ["arg0"]), ("Mul", ["%0", "%1"]),
        ("as_u128", ["$fields"]), ("#case other 0", ["%3"]), ("Div", ["%2", "%3"]),
        ("as_usize", ["%5"])], "%6"))

    require("rustbox_cpio", "fn read(", ([
        ("#record @closure @body visit", [r'closure3"!visit\targ1\targ2\t=%0"', "arg1"]),
        ("read_segments", ["arg0", "%0"])], "%1"))
    require("rustbox_cpio", "fn read::{closure#0}(", ([
        ("#tuple", ["arg1", "arg2"]), ("#apply", ["$visit", "%0"])], "%1"))
    prefix = [("read_prefix", ["arg0", "arg1"]), ("#try", ["%0"]), ("is_some", ["%1"])]
    require("rustbox_cpio", "fn read_segments(", [
        (prefix+[("#when false", ["%2"]), ("Ok", ["()"])], "%4"),
        (prefix+[("#when true", ["%2"]), ("into", ['"expected newc or crc archive"']),
                 ("Err", ["%4"])], "%5")])

    # Runtime switches on the size. CTFE tests a separate equality bit.
    windows = [candidates[k][0] for k in hits if k[0].startswith("compcol-") and "::with_lead(" in k[2]]
    for ctfe in (False, True):
        slack = "$lzma::kernel::WINDOW_SLACK" if ctfe else "512"
        paths = []
        for case, flag, n in (("other", "false", "arg0"), ("equal", "true", "1")):
            branch = ([("Eq", ["arg0", "0"]), ("#when "+flag, ["%1"])] if ctfe
                      else [("#case "+case+" 0", ["arg0"])])
            paths.append(([("Vec::new", [])]+branch+[("saturating_add", [slack, "arg1"]),
                ("#record Window buf dict_size slack pos full pos_off",
                 ["%0", n, "%3" if ctfe else "%2", "0", "false", "0"])], "%4" if ctfe else "%3"))
        if paths not in windows:
            raise ValueError(("LZMA window", windows))
        windows.remove(paths)
    if windows:
        raise ValueError("unexpected LZMA window")
    require("rustbox_primitive_core", "fn shred_periodic_bytes(", ([
        ("BitAnd", ["arg0", "4095"]), ("Shl", ["%0", "12"]), ("BitOr", ["%0", "%1"]),
        ("Shr", ["%2", "4"]), ("BitAnd", ["%3", "255"]), ("as_u8", ["%4"]),
        ("Shr", ["%2", "8"]), ("BitAnd", ["%6", "255"]), ("as_u8", ["%7"]),
        ("BitAnd", ["%2", "255"]), ("as_u8", ["%9"]), ("#tuple", ["%5", "%8", "%10"])], "%11"))
    prime = "11400714785074694791"
    require("zrip_core", "fn xxh64_round(", ([
        ("wrapping_mul", ["arg1", "14029467366897019727"]), ("wrapping_add", ["arg0", "%0"]),
        ("rotate_left", ["%1", "31"]), ("wrapping_mul", ["%2", prime])], "%3"))
    require("zrip_core", "fn xxh64_merge_round(", ([
        ("xxh64_round", ["0", "arg1"]), ("BitXor", ["arg0", "%0"]),
        ("wrapping_mul", ["%1", prime]), ("wrapping_add", ["%2", "9650029242287828579"])], "%3"))

    require("rustbox_tar", "fn finish(", ([
        ("#repeat 1024", ["0"]), ("#tuple", ["%0"]), ("#apply", ["arg0", "%1"])], "%2"))
    require("rustbox_objdump", "fn push_hex_byte(", ([
        ("Shr", ["arg1", "4"]), ("as_usize", ["%0"]), ("#index", ["$HEX", "%1"]),
        ("as_char", ["%2"]), ("push", ["arg0", "%3"]), ("BitAnd", ["arg1", "15"]),
        ("as_usize", ["%5"]), ("#index", ["$HEX", "%6"]), ("as_char", ["%7"]),
        ("push", ["arg0", "%8"])], "()"))
    baud = "$ports::stty::BAUD"
    require("rustbox_primitives", "fn baud_rate(", ([
        ("BitAnd", ["arg0", "15"]), ("Shr", ["arg0", "8"]), ("BitAnd", ["%1", "16"]),
        ("BitOr", ["%0", "%2"]), ("as_usize", ["%3"]), ("#index", [baud, "%4"])], "%5"))
    require("rustbox_primitives", "fn baud_to_cflag(", ([
        ("iter", [baud]), ("#record @closure @body rate", [r'closure1"!Eq\targ0\t$rate\t=%0"', "arg0"]),
        ("position", ["%0", "%1"]), ("#try", ["%2"]), ("as_u32", ["%3"]),
        ("BitAnd", ["%4", "15"]), ("BitAnd", ["%4", "16"]), ("Shl", ["%6", "8"]),
        ("BitOr", ["%5", "%7"]), ("Some", ["%8"])], "%9"))
    for kind, limit, bias in (("ll", "64", "19"), ("ml", "128", "36")):
        prefix = [("Sub", ["arg0", "3"])] if kind == "ml" else []
        x = "%0" if prefix else "arg0"
        a0, _, a2, a3, a4, a5, a6, a7, a8, a9 = ["%"+str(i+len(prefix)) for i in range(10)]
        test = prefix+[("Lt", [x, limit])]
        require("zrip_encode", "fn "+kind+"_split(", [
            (test+[("#when false", [a0]), ("leading_zeros", [x]), ("Sub", ["31", a2]),
                   ("as_u8", [a3]), ("Add", [a4, bias]), ("Shl", ["1", a3]), ("Sub", [x, a6]),
                   ("#tuple", [a5, a3, a7])], a8),
            (test+[("#when true", [a0]), ("as_usize", [x]), ("#index", ["$block_encoder::"+kind.upper()+"_ROWS", a2]),
                   ("as_u8", [a3]), ("Shr", [a3, "8"]), ("BitAnd", [a5, "255"]), ("Shr", [a3, "16"]),
                   ("Sub", [x, a7]), ("#tuple", [a4, a6, a8])], a9)])

    used = "arg0.bits_consumed"
    require("zrip_core", ">::read_bits_branchless(_1: &mut ReverseBitReader", ([
        ("BitAnd", [used, "63"]), ("Shl", ["arg0.container", "%0"]), ("Shr", ["%1", "1"]),
        ("as_u32", ["arg1"]), ("Sub", ["63", "%3"]), ("Shr", ["%2", "%4"]),
        ("as_u32", ["%5"]), ("Add", [used, "%3"]), ("#store "+used, ["%7"])], "%6"))
    read = [("#case other 0", ["arg1"]), ("refill", ["arg0"]), ("#load "+used, []),
            ("saturating_sub", ["64", "%2"]), ("as_u32", ["arg1"]), ("Gt", ["%4", "%3"])]
    require("zrip_core", ">::read_bits(_1: &mut ReverseBitReader", [
        (read+[("#when false", ["%5"]), ("#load arg0.container", []), ("#load "+used, []),
               ("Shl", ["%7", "%8"]), ("Sub", ["64", "%4"]), ("Shr", ["%9", "%10"]),
               ("as_u32", ["%11"]), ("#load "+used, []), ("Add", ["%13", "%4"]),
               ("#store "+used, ["%14"]), ("Ok", ["%12"])], "%16"),
        (read+[("#when true", ["%5"]), ("Err", ["$DecompressError::InputExhausted"])], "%7"),
        ([("#case equal 0", ["arg1"]), ("Ok", ["0"])], "%1")])

    scan = [("iter", ["arg0"]), ("position", ["%0", r'closure1"!Eq\targ0\t0\t=%0"'])]
    require("rustbox_tar", "fn cstr(", [
        (scan+[("#option 0", ["%1"])], "arg0"),
        (scan+[("#option 1", ["%1"]), ("#record RangeTo end", ["%2"]), ("#index", ["arg0", "%3"])], "%4")])

    for width, data, crate, name in ((4, "arg0", "compcol", "fn load4("),
                                     (8, "arg0.data", "zrip_core", "::load_u64(_1: &BitReader")):
        read = [("Add", ["arg1", str(width)]), ("#record Range start end", ["arg1", "%0"]), ("get", [data, "%1"])]
        full = read+[("#option 1", ["%2"]), ("try_into", ["%3"]), ("unwrap", ["%4"]),
                     (f"u{8*width}::from_le_bytes", ["%5"])]
        short = read+[("#option 0", ["%2"])]
        if width == 8:
            short.extend([("#repeat 8", ["0"]), ("#record RangeFrom start", ["arg1"]), ("get", [data, "%5"]),
                          ("#array", []), ("unwrap_or", ["%6", "%7"]), ("len", ["%8"]),
                          ("#record RangeTo end", ["%9"]), ("#index", ["%4", "%10"]),
                          ("copy_from_slice", ["%11", "%8"]), ("u64::from_le_bytes", ["%4"])])
        require(crate, name, [(short, "0" if width == 4 else "%13"), (full, "%6")])

    gap = [("Gt", ["arg0.lo", "arg1.hi"])]
    require("rustbox_primitives", "fn ranges::{closure#3}(", [
        (gap+[("#when false", ["%0"]), ("max", ["arg1.hi", "arg0.hi"]), ("#store arg1.hi", ["%2"])], "true"),
        (gap+[("#when true", ["%0"])], "false")])
    head = [("first", ["arg0.s"]), ("Some", ["arg1"]), ("Eq", ["%0", "%1"])]
    for crate in ("rustbox_flex", "rustbox_jq"):
        require(crate, "::eat(_1: &mut "+("pattern::Parser" if crate == "rustbox_flex" else "JsonLexer"), [
            (head+[("#when false", ["%2"])], "false"),
            (head+[("#when true", ["%2"]), ("#record RangeFrom start", ["1"]),
                   ("#index", ["arg0.s", "%4"]), ("#store arg0.s", ["%5"])], "true")])

    marked = [("Eq", ["arg0.state", "$ServiceState::Starting"])]
    starting = marked+[("#when true", ["%0"])]
    daemon = starting+[("#when false", ["arg0.config.oneshot"]), ("Eq", ["arg0.phase", "$ServicePhase::Run"])]
    require("rust_init", "::mark_ready(_1: &mut RunningService)", [
        (marked+[("#when false", ["%0"])], "()"), (starting+[("#when true", ["arg0.config.oneshot"])], "()"),
        (daemon+[("#when false", ["%3"])], "()"),
        (daemon+[("#when true", ["%3"]), ("#store arg0.ready", ["true"]),
                ("#store arg0.start_deadline", ["$None"]), ("#store arg0.state", ["$ServiceState::Running"])], "()")])

    charge = [("saturating_add", ["arg0.nodes", "arg1"]), ("#store arg0.nodes", ["%0"]),
              ("#load arg0.nodes", []), ("Gt", ["%2", "16384"])]
    require("rustbox_flex", "::bump(_1: &mut pattern::Parser", [
        (charge+[("#when false", ["%3"]), ("Ok", ["()"])], "%5"),
        (charge+[("#when true", ["%3"]), ("into", ['"scanner pattern exceeds node budget"']),
                 ("Err", ["%5"])], "%6")])

    tick = [("saturating_add", ["arg0.steps", "1"]), ("#store arg0.steps", ["%0"]),
            ("#load arg0.steps", []), ("Gt", ["%2", "200000000"])]
    size = tick+[("#when false", ["%3"]), ("len", ["arg0.out"]), ("Gt", ["%5", "16777216"])]
    require("rustbox_bc", "::tick(_1: &mut BcVm)", [
        (size+[("#when false", ["%6"]), ("Ok", ["()"])], "%8"),
        (size+[("#when true", ["%6"]), ("Err", ['b"Output size budget exceeded"'])], "%8"),
        (tick+[("#when true", ["%3"]), ("Err", ['b"Execution step budget exceeded"'])], "%5")])

    limits = []
    fields = ["arg0.hash_log", "arg0.chain_log", "arg0.window_log"]
    for key in fields:
        bounds = ["10", "27"] if key == fields[-1] else ["6", "30"]
        limits.extend([("clamp", [key, *bounds]), ("#store "+key, ["%"+str(len(limits))])])
    limits.append(("strategy::src_log", ["arg1"]))
    for key in fields:
        limits.extend([("#load "+key, []), ("min", ["%"+str(len(limits)), "%6"])])
        if key != fields[-1]:
            limits.append(("max", ["%"+str(len(limits)-1), "6"]))
        limits.append(("#store "+key, ["%"+str(len(limits)-1)]))
    require("zrip_encode", "fn clamp_params_to_src_size(", (limits, "()"))


def tag_rules(candidates, formulas):
    # Independent tag numbers, fields and polarities for the ABI predicates.
    # Also require a bit-vector certificate for every comparison.
    rules = {
        "DT_NULL": ("d_tag", "Ne", 0, 3), "DT_NEEDED": ("d_tag", "Eq", 1, 1),
        "PT_DYNAMIC": ("p_type", "Eq", 2, 1), "PT_INTERP": ("p_type", "Eq", 3, 2),
        "PT_NOTE": ("p_type", "Eq", 4, 1), "SHT_NOTE": ("sh_type", "Eq", 7, 1),
        "SHT_SYMTAB": ("sh_type", "Eq", 2, 1), "SHT_STRTAB": ("h.sh_type", "Ne", 3, 3),
        "SHT_GNU_VERSYM": ("sh_type", "Eq", 0x6fffffff, 1),
        "ACL_MASK": ("tag", "Eq", 16, 3), "ACL_GROUP_OBJ": ("tag", "Eq", 4, 1),
    }
    found = Counter()
    arithmetic = {row[:2] for row in formulas}
    for key, (spec, _, _) in candidates.items():
        if key[:2] not in arithmetic or not (raw := bindings.rust(key[2])):
            continue
        for arg in raw[1]:
            if not arg.startswith("$") or arg[1:] not in rules:
                continue
            field, comparison, number, _ = rules[arg[1:]]
            if spec != ([(comparison, ["arg0."+field, str(number)])], "%0"):
                raise ValueError((key, spec))
            found[arg[1:]] += 1
    if found != Counter({k: r[3] for k, r in rules.items()}):
        raise ValueError(("ELF or ACL comparisons", found))


def validate(arch, files, out, checked, pool=None):
    hits, proofs, counts, formulas = {}, {}, Counter(), []
    reader = out/"reader/debug/release-types"
    links, drops, literals = {}, {}, {}
    reductions = {}
    candidates = {k: (s, c, w) for k, s, c, w in discover(arch, files, out, checked, reader, True, links, drops, literals, hits, reductions)
                  if c and matches(s, c)}
    if sorted(p for _, p in hits.values()) != ["stepSpec", "unarySpec"]:
        raise ValueError(("test cursor coverage", hits))
    ready = linked(candidates, links, checked)
    # Keep each shared project view tied to a separately checked implementation.
    for crate, ty in (("binbun_x86", "State"), ("rustbox_jq", "RcStr"), ("zrip_encode", "MatchTable"),
                      ("rustbox_sys", "Files<'_>"), ("rustbox_init_abi", "PathBuf")):
        refs = [k for k in ready if k[0].startswith(crate+"-") and "::deref(_1: &"+ty+")" in k[2]]
        if len(refs) != 1:
            raise ValueError(("missing shared view", crate, ty))
    if sum(k[0].startswith("binbun_x86-") and ">::deref_mut(_1: &mut State) -> &mut Fields" in k[2]
           for k in ready) != 1:
        raise ValueError("missing mutable decoder fields")
    on_error = error_owners(ready & candidates.keys())
    covered = Counter(
        (key[0].rsplit("-", 1)[0], key[2].split("(", 1)[0])
        for key in ready if isinstance(drops.get(key), tuple))
    expected = Counter(cleanup_rules().keys())
    if covered != expected:
        raise ValueError(("cleanup coverage", expected-covered, covered-expected))
    scoped_keys = Counter((k[0].rsplit("-", 1)[0], k[2].split("(", 1)[0])
                          for k, (_, code, _) in candidates.items() if k in ready and
                          any(op == "#drop" for trace in (code if isinstance(code, list) else [code])
                              for op, _ in trace[0]))
    if scoped_keys != Counter(scope_rules().keys()):
        raise ValueError(("scope coverage", scoped_keys, scope_rules().keys()))
    for key, (spec, code, widths) in candidates.items():
        if key not in ready:
            continue
        kind = "closure" if closure.search(key[2]) else "function"
        errors = on_error.get(key)
        if errors:
            indices = {site for ops, _ in (spec if isinstance(spec, list) else [spec])
                       for i, (op, _) in enumerate(ops) if op == "#try"
                       for site in (i, (i, ops[i-1][0]))}
            if errors.keys() - indices:
                raise ValueError(("missing error exits", key))
        claim = theorem(spec, code, drops.get(key), errors, live_fields(key))
        if key in drops:
            counts["cleanup"] += 1
        hits[key] = "chain_"+kind, proofs.setdefault(claim, f"chain{len(proofs)}")
        counts[kind] += 1
        if key in links:
            counts["callbacks"] += 1
            if any(name.startswith("#record @closure ") for ops, *_ in
                   (code if isinstance(spec, list) else [code]) for name, _ in ops):
                counts["captures"] += 1
        for attempt in {" ".join(op.split()[:2]) for ops, *_ in (code if isinstance(spec, list) else [code])
                        for op, _ in ops if op.startswith("#try ")}:
            counts[attempt] += 1
        indexed = sum(op.startswith("#index ") for ops, *_ in (code if isinstance(spec, list) else [code])
                      for op, _ in ops)
        if indexed:
            counts["indices"] += indexed
            counts["indexed"] += 1
        if isinstance(spec, list):
            if any(op.startswith("#case ") for path in code for op, _ in path[0]):
                counts["scalar"] += 1
            counts["branching"] += 1
            counts["paths"] += len(spec)
            continue
        if formula := arithmetic(spec, code, widths):
            proof = proofs.setdefault(formula, f"bits_{len(proofs)}")
            formulas.append((*key[:2], hits[key][1], proof))
            counts["arithmetic"] += 1
    # Couple decoderFields to the bit operations in the checked bodies.
    for fn, count, fields in (("intel", 1, [("BitAnd", ["arg0.0", "2047"])]),
                             ("has", 2, [("Shr", ["arg0.0", "23"]), ("BitAnd", ["%0", "63"]),
                                         ("BitAnd", ["%3", "arg1"])]),
                             ("operand_range", 1, [("Shr", ["arg0.0", "11"]), ("BitAnd", ["%0", "4095"]),
                                                   ("BitAnd", ["%3", "8191"]), ("Shr", ["%3", "13"])])):
        keys = [k for k in hits if k[0].startswith("binbun_x86-") and
                "::"+fn+"(_1: InstructionInfo" in k[2]]
        if len(keys) != count:
            raise ValueError((fn, keys))
        for k in keys:
            if [x for x in candidates[k][0][0] if x[0] in ("BitAnd", "Shr")] != fields:
                raise ValueError(k)
    base_rules(candidates, hits)
    store_rules(candidates, hits)
    tag_rules(candidates, formulas)
    block_reads(candidates, hits)
    quotient_rules(arch, out, candidates, hits)
    deadlines(candidates, hits)
    retry = spawn_failure(candidates, hits)
    folded.limits(candidates, hits)
    folded.unpack(arch, out, candidates, hits)
    # Both predicates receive exactly two consecutive records from windows(2).
    for crate, name, op, field in (("rustbox_primitives", "partitions::validate", "Gt", "1"),
                                    ("rustbox_sys", "outputs", "Eq", "0")):
        key, = [k for k in hits if k[0].startswith(crate+"-") and
                k[2].startswith("fn "+name+"::{closure#1}(")]
        if candidates[key][0] != ([("#index", ["arg0", "0"]), ("#index", ["arg0", "1"]),
                                   (op, ["%0."+field, "%1.0"])], "%2"):
            raise ValueError(("window comparison", key))
    # Bind extensionSpec to both early exits, the dot test, and the lazy suffix.
    parent, = [k for k in hits if k[0].startswith("rustbox_init_abi-") and ">::extension(" in k[2]]
    child, = [k for k in links[parent] if "::extension::{closure#1}" in k[2]]
    ops, ret = candidates[parent][0]
    if (ret != "%7" or len(ops) != 8 or ops[:6] != [
            ("file_name", ["arg0"]), ("#try", ["%0"]), ("iter", ["%1.0"]),
            ("rposition", ["%2", r'closure1"!Eq\targ0\t46\t=%0"']), ("#try", ["%3"]), ("Gt", ["%4", "0"])]
            or ops[6][0] != "#record @closure @body name i" or ops[6][1][1:] != ["%1.0", "%4"]
            or ops[7] != ("then", ["%5", "%6"]) or candidates[child][0] != ([
                ("Add", ["$i", "1"]), ("#record RangeFrom start", ["%0"]),
                ("#index", ["$name", "%1"]), ("Path::new", ["%2"])], "%3")):
        raise ValueError(("path extension", parent))
    word_reads.validate(arch, out, candidates, hits)
    lzma_states.validate(arch, files, out, candidates, hits, literals)
    sha2.validate(arch, files, out, candidates, hits)
    with (out/(arch+"-callbacks.tsv")).open("w") as table:
        print("mir", "caller", "callee", sep="\t", file=table)
        for key in hits:
            for target in links.get(key, ()):
                print(*key[:2], target[1], sep="\t", file=table)
    with (out/(arch+"-chain-bits.tsv")).open("w") as table:
        print("mir", "line", "trace", "formula", sep="\t", file=table)
        for row in formulas:
            print(*row, sep="\t", file=table)
    extra = int(arch == "x86_64")
    # The empty sysreg_name override and its CTFE copy are gone. Require
    # the direct lookup and both render paths in addition to the surviving traces.
    sysreg = {sig.split(">::")[-1].split("(")[0] for path, _, sig in checked
              if path.startswith("fARM64-") and sig.startswith("fn sysreg::<impl at ")}
    if not {"name", "text", "render", "render_to"} <= sysreg:
        raise ValueError("missing system register checks")
    # The shared parse_id replaces three filter closures. Their two callers
    # now delegate directly. The remaining fallback uses the binding proof.
    if not any(sig.startswith("fn resolve_gid::{closure#0}(") and kind == "binding_invoke"
               for (_, _, sig), (kind, _) in checked.items()):
        raise ValueError("missing parse_id fallback")
    # Two DNS loads now use the checked get_u16 contract in word_reads.
    # login_uid replaces logname’s Reader closure and its indexed slice.
    # ZonePath checks the date loader and pinned input selection, including
    # their two captures and the lifetime of each selected timezone buffer.
    if {name for owner,name in checked.values() if owner=='zone_path'} != {'inputKind','dateZone','regularInput','configBytes'}:
        raise ValueError("missing timezone input contracts")
    # A single type lookup replaces three map closures and a DST search.
    if sum('::resolve_ref::{closure#' in sig and kind=='chain_closure'
           for (_, _, sig), (kind, _) in hits.items()) != 1:
        raise ValueError("missing TZif type lookup")
    required = Counter(function=1890, closure=1218+2*extra, arithmetic=94+extra,
                       branching=1001, paths=4556, callbacks=478+extra, cleanup=98, captures=176,
                       scalar=383, indices=681, indexed=303)
    required.update({"#try Option": 71, "#try Result": 232})
    missing = required - counts
    if missing:
        raise ValueError(("lost ordered expressions", missing))
    # Bound the kernel's memory while preserving global certificate identifiers.
    header = (here / "chains.lean.in").read_text()
    header += f"\ntheorem spawnFailure : {retry}\n#print axioms spawnFailure\n"
    shared = ["slice_spec", "element_spec", "interval", "branch", "negatedBranch", "scalarBranch", "signedZero", "dispatch", "blockCeiling",
              "dayParts", "tabs", "sizeEstimate", "blockRead", "decoderFields", "baseIndex", "sizePoint",
              "tailParts", "stopDeadline", "cutUnion", "eatByte", "readyGate",
              "latestField", "chargeBound", "tickOrder", "hashBudget", "windowBudget", "tagResult", "releaseResult", "stepSpec", "unarySpec",
              "disjointWindows", "distinctWindows", "extensionSpec", "consumeSpec", "popSpec", "outputMode", "dueNow", "rexNibble", "seqRoundTrip", "comparePrefix", "permutationBytes", "tarName", "wordTail", "searchInsert", "servicePool", "bufferedRead", "listenerWait", "season", "windowLog", "checksumWord", "setInsert", "decimalDigits", "macroPop", "getoptPrefix", "chunkChoice", "chargeSpec", "ratioSpec", "initialRun", "historyAppend", "decodeBytes", "blockHeader", "deflateLevel", "regexSuffix", "firstArm", "ntpParts", "hcIndex", "reverseField", "lzmaProperties", "gzipFlags", "deflateSizes", "nextTab", "rateNearest", "padShare", "cpioEndSpec", "visitEntries", "periodicBytes", "hashRotate", "windowLead", "splitLength", "splitRow", "baudSlot", "byteDigits", "tarEndBlocks", "wordTab", "distanceSlot", "vsibIndex", "vsibScale", "spawnFailure"]
    equations = sorted({term for k in reductions.keys() & hits.keys() for term in reductions[k]})
    if len(equations) < 43:
        raise ValueError("missing inline arithmetic")
    with (out/(arch+"-inline.lean")).open("w") as f:
        print("import Std\nnamespace Checked", file=f)
        for i, term in enumerate(equations):
            print(f"theorem fold{i} : {term} := by decide +kernel\n#print axioms fold{i}", file=f)
    check_lean(out/(arch+"-inline.lean"), [f"fold{i}" for i in range(len(equations))])
    pending = []
    items = list(proofs.items())
    start = 0
    while start < len(items):
        stop, lines = start, 0
        while stop < len(items):
            lines += items[stop][0].count("\n") + 2
            if stop > start and lines > 24000:
                break
            stop += 1
        batch = items[start:stop]
        dest = out/f"{arch}-chains-{start}.lean"
        with dest.open("w") as f:
            f.write(header)
            for claim, proof in batch:
                if claim.count("\n") > 4000:
                    f.write("set_option maxHeartbeats 500000 in\n")
                f.write(f"theorem {proof} {claim}\n#print axioms {proof}\n")
        names = shared+[proof for _, proof in batch]
        if pool is None:
            check_lean(dest, names)
        else:
            pending.append(pool.submit(check_lean, dest, names))
        start = stop
    for job in pending:
        job.result()
    print(arch, len(hits)-2, "ordered expressions and two test cursor contracts", counts, len(proofs), "certificates")
    for key, proof in patch_reverse.validate(arch, out, files, candidates, hits).items():
        if key in checked:
            raise ValueError(key)
        hits.setdefault(key, ("chain_reverse", proof))
    return hits
