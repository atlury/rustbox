"""Release switch classifiers. Check all branch targets, including the default.

Use named enum variants and source field declarations, never assume their order.
Mode labels are pairs for zero and nonzero sizes. flag_mut returns a field identity.
"""
import json
import re

from values import bodies, check_lean, declarations, here, instructions

# A Linux dirent type is the file type nibble. find leaves DT_DIR for
# traversal, which needs directory metadata even when d_type is available.
dtype = dict(zip((1, 2, 4, 6, 8, 10, 12), "pcdbfls"))
labels = dict(zip(dtype, ("fifo", "character special file", "directory", "block special file",
                           "regular file", "symbolic link", "socket")))
kinds = {k << 12: ("regular empty file" if k == 8 else v, v) for k, v in labels.items()}
unknown = ("weird file", "weird file")
dead = object()


def yes(names):
    return dict.fromkeys(names.split(), True)


def no(names):
    return dict.fromkeys(names.split(), False)


builtin = "m4::Builtin"
df = "ports::df::DfCol"
enums = {
    "m4::needs_parens": (builtin, "bool", True, no(
        "Dnl Divert Undivert Divnum Changequote Changecom M4Exit Dumpdef File Line Program "
        "Debugmode Debugfile Traceon Traceoff Sysval")),
    "m4::gnu_extension": (builtin, "bool", False, yes(
        "Regexp Patsubst Format Changeword Builtin Indir File Line Program Debugmode Debugfile Esyscmd")),
    "builtin_groks_macro": (builtin, "bool", False, yes("Define Pushdef Builtin Indir")),
    "m4::prec": ("m4::EvalTok", "u8", 0, {name: rank for rank, group in enumerate(
        ["LOr", "LAnd", "Or", "Xor", "And", "Assign Eq NotEq", "Gt Gteq Ls Lseq", "LShift RShift",
         "Plus Minus", "Times Divide Modulo", "Exponent"], 1) for name in group.split()}),
    "df::is_right_aligned": (df, "bool", True, no("Source Fstype File Target")),
    "df::min_width": (df, "usize", dead, dict(Source=14, Fstype=4, Itotal=5, Iused=5, Iavail=5,
        Ipcent=4, Size=5, Used=5, Avail=5, Pcent=4, File=0, Target=0)),
    "findutils::names": ("ports::findutils::XargsExcl", "(&str, &str)", dead, {
        "MaxArgs": ("--max-args", "--max-args/-n"), "MaxLines": ("--max-lines", "--max-lines/-l"),
        "Replace": ("--replace", "--replace/-I/-i")}),
    "is_legacy_sum": ("ports::cksum::DigestAlg", "bool", False, yes("Bsd Sysv Crc Crc32b")),
    "base_codec::base32_hex": ("ports::base_codec::Format", "Option<bool>", None,
                               dict(Base32=False, Base32Hex=True)),
}
direct = {
    "acl_tag_order": ("u16", "u8", 6, {1 << i: i for i in range(6)}),
    "mode_to_type_char": ("u32", "u8", ord("?"), {k << 12: ord(v) for k, v in dtype.items()}),
    "findutils::dtype_to_mode": ("u8", "Option<u32>", None, {k: k << 12 for k in dtype if k != 4}),
    "ls::dtype_to_mode": ("u8", "u32", 0, {k: k << 12 for k in dtype}),
    "file_type_label": ("&libc::{arch}::stat", "&[u8]", unknown, kinds),
    "file_type_str": ("u32, _2: i64", "&[u8]", unknown, kinds),
    "flag_mut": ("&mut TermiosState, _2: u8", "&mut u32", "c_lflag",
                 {0: "c_cflag", 1: "c_iflag", 2: "c_oflag"}),
    "elf_machine_name": ("u16", "&str", "unknown architecture", {
        2: "SPARC", 18: "SPARC", 43: "SPARC", 3: "Intel 80386", 8: "MIPS", 20: "PowerPC or cisco 4500",
        21: "64-bit PowerPC or cisco 7500", 22: "IBM S/390", 40: "ARM", 62: "x86-64",
        183: "ARM aarch64", 243: "UCB RISC-V", 247: "Linux BPF", 258: "LoongArch"}),
    "elf_osabi_name": ("u8", "&str", "UNIX", {0: "SYSV", 3: "GNU/Linux", 9: "FreeBSD", 255: "standalone"}),
    "fstype_name": ("u64", "&[u8]", "unknown", {
        0x794c7630: "overlayfs", 0xef53: "ext2/ext3", 0x01021994: "tmpfs", 0x9fa0: "proc",
        0x62656572: "sysfs", 0x1cd1: "devpts", 0x52654973: "reiserfs", 0x58465342: "xfs", 0x9123683e: "btrfs"}),
}


def require(cond, ctx):
    if not cond:
        raise ValueError(("unexpected classifier", ctx))


def literal(v, ty):
    if v is dead:
        return "none"
    if ty.startswith("Option"):
        val = "none" if v is None else "some " + json.dumps(v)
    elif isinstance(v, tuple):
        val = "(" + ", ".join(map(json.dumps, v)) + ")"
    else:
        val = json.dumps(v)
    return "some (" + val + ")"


def classifier(name, sig, g, arch, table, fields):
    enum = name in enums
    arg, ty, default, rules = (enums if enum else direct)[name]
    neg = enum and default is True
    operand, prefix = "copy _1", []
    if enum:
        tags = {case: int(tag) for case, tag, _ in table[arg]}
        require(len(set(tags.values())) == len(tags), arg)
        if default is dead:
            require(tags.keys() == rules.keys(), arg)
        rules = {tags[k]: v for k, v in rules.items()}
        arg = arg.removeprefix("ports::") if arg.endswith("::Format") else arg.split("::")[-1]
        temp = "_3" if neg else "_2"
        prefix, operand = [f"{temp} = discriminant(_1);"], "move " + temp
    elif name == "flag_mut":
        operand = "copy _2"
    elif name in ("mode_to_type_char", "file_type_str", "file_type_label"):
        src = "copy _1"
        if name == "file_type_label":
            prefix.append(f"_3 = copy ((*_1).{fields['stat'].index('st_mode')}: u32);")
            src = "move _3"
        temp = "_3" if name == "file_type_str" else "_2"
        prefix.append(f"{temp} = BitAnd({src}, const 61440_u32);")
        operand = "copy " + temp
    rust = ty.replace("Option", "core::option::Option")
    require(sig == f"fn {name}(_1: {arg.format(arch=arch)}) -> {rust} {{", sig)
    require(g[-1] == (["_0 = Not(move _2);", "return;"] if neg else ["return;"]), name)
    require(g[0][:-1] == prefix, name)
    m = re.fullmatch(re.escape(f"switchInt({operand}) -> [") + r"((?:\d+: bb\d+, )+)otherwise: bb(\d+)\];", g[0][-1])
    require(m, name)
    arms = sorted((int(k), int(i)) for k, i in re.findall(r"(\d+): bb(\d+)", m[1]))
    require([k for k, _ in arms] == sorted(rules), name)
    fallback = int(m[2])
    seen = {0, len(g)-1}

    def read(i, nested=False):
        require(0 < i < len(g)-1, i)
        seen.add(i)
        b = g[i]
        if b == ["unreachable;"]:
            require(i == fallback and default is dead, name)
            return dead
        if kinds is rules and not nested and b[-1].startswith("switchInt"):
            size = [] if name == "file_type_str" else [f"_4 = copy ((*_1).{fields['stat'].index('st_size')}: i64);"]
            op = "_4" if size else "_2"
            branch = re.fullmatch(rf"switchInt\(copy {op}\) -> \[0: bb(\d+), otherwise: bb(\d+)\];", b[-1])
            require(branch and b[:-1] == size, name)
            return tuple(read(int(dest), True) for dest in branch.groups())
        final = f"goto -> bb{len(g)-1};"
        if nested and name == "file_type_str":
            require(g[-2] == [final], name)
            seen.add(len(g)-2)
            final = f"goto -> bb{len(g)-2};"
        dst = "_2" if neg else "_0"
        require(len(b) == 2 and b[1] == final and b[0].startswith(dst + " = "), b)
        expr = b[0][5:]
        if ty == "bool" and expr in ("const false;", "const true;"):
            return (expr == "const true;") != neg
        if ty in ("u8", "u32", "usize") and (m := re.fullmatch(r"const (\d+)_" + ty + ";", expr)):
            return int(m[1])
        if ty.startswith("Option"):
            inner = ty[7:-1]
            ctor = f"const core::option::Option::<{inner}>::"
            if expr == ctor + "None;":
                return None
            if m := re.fullmatch(re.escape(ctor) + r"Some\((true|false|\d+_u32)\);", expr):
                return json.loads(m[1].removesuffix("_u32"))
        if ty == "&mut u32" and (m := re.fullmatch(r"&mut \(\(\*_1\)\.(\d+): u32\);", expr)):
            return fields["tty"][int(m[1])]
        if ty == "(&str, &str)" and (m := re.fullmatch(r'\(const "([-/a-zA-Z]+)", const "([-/a-zA-Z]+)"\);', expr)):
            return m.groups()
        if ty == "&str" and (m := re.fullmatch(r'const "([\w /-]+)";', expr)):
            return m[1]
        if ty == "&[u8]" and (m := re.fullmatch(r'const b"([\w /-]+)" as &\[u8\] \(PointerCoercion\(Unsize, Implicit\)\);', expr)):
            return (m[1], m[1]) if kinds is rules and not nested else m[1]
        raise ValueError((name, expr))

    labels = {i: read(i) for i in {fallback, *(v for _, v in arms)}}
    require(len(seen) == len(g), name)
    carrier = {"bool": "Bool", "Option<bool>": "Option Bool", "Option<u32>": "Option Nat",
               "&mut u32": "String", "&str": "String", "(&str, &str)": "String × String",
               "&[u8]": "String × String" if kinds is rules else "String"}.get(ty, "Nat")
    blocks = ", ".join(literal(labels.get(i, dead), ty) for i in range(len(g)))
    values = f"(atBlock (α := {carrier}) [{blocks}])"
    expected = ", ".join(f"({k}, {literal(v, ty)})" for k, v in sorted(rules.items()))
    return (f"dispatch {arms} {values} {fallback}",
            f"([{expected}].lookup key).getD ({literal(default, ty)})", f"{arms} {values} {fallback}")



letters = "(65 ≤ x ∧ x ≤ 90) ∨ (97 ≤ x ∧ x ≤ 122)"
alnum = letters + " ∨ (48 ≤ x ∧ x ≤ 57)"
space = "x = 32 ∨ (9 ≤ x ∧ x ≤ 13)"
horizontal = "x = 5760 ∨ (8192 ≤ x ∧ x ≤ 8202 ∧ x ≠ 8199) ∨ x = 8287 ∨ x = 12288"
parameters = {"is_unicode_sep": "char", "is_unicode_space": "u32, _2: bool",
              "is_iso88591_space": "u8, _2: bool", "is_base32_symbol": "u8, _2: bool",
              "fp_misc_scalar_allowed": "u32, _2: u32"}
predicates = {
    "is_unicode_sep": f"x = 9 ∨ x = 32 ∨ {horizontal}",
    "is_unicode_space": (f"{space} ∨ {horizontal} ∨ x = 8232 ∨ x = 8233 ∨ "
                         "(¬flag ∧ (x = 160 ∨ x = 8199 ∨ x = 8239 ∨ x = 8288))"),
    "is_iso88591_space": f"{space} ∨ (¬flag ∧ x = 160)",
    "is_base32_symbol": ("(flag ∧ ((48 ≤ x ∧ x < 58) ∨ (65 ≤ x ∧ x < 87))) ∨ "
                         "(¬flag ∧ ((65 ≤ x ∧ x < 91) ∨ (50 ≤ x ∧ x < 56)))"),
    "fp_misc_scalar_allowed": ("(x = 0 ∧ 26 ≤ y ∧ y ≤ 29) ∨ "
                               "(x = 1 ∧ ((12 ≤ y ∧ y ≤ 14) ∨ y = 26 ∨ y = 27 ∨ y = 29))"),
    "is_ident_start": letters + " ∨ x = 95", "is_ident_cont": alnum + " ∨ x = 95",
    "is_base64_char": alnum + " ∨ x = 43 ∨ x = 47",
    "is_portable_byte": alnum + " ∨ x = 45 ∨ x = 46 ∨ x = 47 ∨ x = 95",
    "ptx::space": space, "dircolors::space": space, "is_xargs_space": space,
    "is_xargs_blank": "x = 9 ∨ x = 32",
    "partitions::is_active": "x = 128", "partitions::is_used": "x ≠ 0",
}
ascii_views = {
    "alphabetic": "(64 < x ∧ x < 91) ∨ (96 < x ∧ x < 123)",
    "alphanumeric": "(47 < x ∧ x < 58) ∨ (64 < x ∧ x < 91) ∨ (96 < x ∧ x < 123)",
    "whitespace": "x = 32 ∨ x = 9 ∨ x = 10 ∨ x = 12 ∨ x = 13",
}


def predicate(name, sig, graph, fields):
    """Translate a finite acyclic scalar classifier to a Lean arithmetic proposition."""
    ref = name == "dircolors::space"
    mbr = name.startswith("partitions::")
    arg = "&partitions::MbrEntry" if mbr else "&u8" if ref else parameters.get(name, "u8")
    require(sig == f"fn {name}(_1: {arg}) -> bool {{", sig)
    field = "boot" if name == "partitions::is_active" else "sys"
    byte = "(*_1)" if ref else "_1"
    seen = set()

    def visit(i, vals, path=()):
        require(i < len(graph), i)
        seen.add(i)
        block = graph[i]
        vals = vals.copy()

        def operand(token):
            if arg == "char" and (m := re.fullmatch(r"const '\\u\{([a-f0-9]+)\}'", token)):
                return str(int(m[1], 16))
            if m := re.fullmatch(r"const (\d+)_(u8|u32)", token):
                require(m[2] == ("u32" if arg.startswith("u32") else "u8"), token)
                return m[1]
            if token.startswith("move "):
                return vals.pop(token[5:])
            if token.startswith("copy "):
                return vals[token[5:]]
            raise ValueError(token)

        for line in block[:-1]:
            m = re.fullmatch(r"(_\d+) = (.+);", line)
            require(m and m[1] not in vals, line)
            dst, expr = m.groups()
            if expr in ("const true", "const false"):
                vals[dst] = expr[6:].capitalize()
            elif expr == "&_1" and arg == "u8":
                vals[dst] = "ref"
            elif mbr and expr == f"copy ((*_1).{fields['mbr'].index(field)}: u8)":
                vals[dst] = "x"
            elif m := re.fullmatch(r"(Le|Gt|Eq|Ne)\(([^,]+), (.+)\)", expr):
                if m[1] == "Ne" and m[3] == "const false":
                    vals[dst] = operand(m[2])
                else:
                    op = {"Le": "≤", "Gt": ">", "Eq": "=", "Ne": "≠"}[m[1]]
                    vals[dst] = f"({operand(m[2])} {op} {operand(m[3])})"
            else:
                raise ValueError(line)
        edge = block[-1]

        def jump(j):
            require(j != i and j not in path, edge)
            return visit(j, vals, (*path, i))

        if edge == "return;":
            return vals["_0"]
        if m := re.fullmatch(r"goto -> bb(\d+);", edge):
            return jump(int(m[1]))
        if m := re.fullmatch(r"(_\d+) = (.+) -> \[return: bb(\d+), unwind unreachable\];", edge):
            require(m[1] not in vals, edge)
            if m[2] == "is_xargs_blank(copy _1)" and name == "is_xargs_space":
                vals[m[1]] = predicates["is_xargs_blank"]
            else:
                t = re.fullmatch(r"core::num::<impl u8>::is_ascii_(\w+)\(move (_\d+)\)", m[2])
                require(t and vals.pop(t[2]) == "ref", edge)
                vals[m[1]] = ascii_views[t[1]]
            return jump(int(m[3]))
        m = re.fullmatch(r"switchInt\((.+)\) -> \[((?:\d+: bb\d+, )+)otherwise: bb(\d+)\];", edge)
        require(m, edge)
        value = operand(m[1])
        arms = re.findall(r"(\d+): bb(\d+)", m[2])
        require(len(dict(arms)) == len(arms), edge)
        if len(set(dest for _, dest in arms)) != 1:
            require(value in ("x", "y"), edge)
            result = jump(int(m[3]))
            for k, dest in reversed(arms):
                result = f"(({value} = {k} ∧ {jump(int(dest))}) ∨ ({value} ≠ {k} ∧ {result}))"
            return result
        hit, miss = jump(int(arms[0][1])), jump(int(m[3]))
        if value in ("x", "y"):
            test = " ∨ ".join(value + " = " + k for k, _ in arms)
        else:
            require([k for k, _ in arms] == ["0"], edge)
            test, hit, miss = value, miss, hit
        return f"((({test}) ∧ {hit}) ∨ (¬({test}) ∧ {miss}))"

    args = {} if mbr else {byte: "x"}
    if "_2:" in arg:
        args["_2"] = "flag" if arg.endswith("bool") else "y"
    expression = visit(0, args)
    require(len(seen) == len(graph), name)
    return expression


def validate(arch, files, out):
    tables = declarations(out / (arch + ".types"))
    fields = {}
    for key, record in (("stat", arch + "::stat"), ("tty", "primitives::terminal::TermiosState"),
                        ("mbr", "partitions::MbrEntry")):
        [[[desc]]] = [t[record] for t in tables.values() if record in t]
        require(desc.startswith("named "), desc)
        fields[key] = desc.split()[1:]
    source = (here / "primitive_switch.lean.in").read_text()
    proofs, hits = [], {}
    for path in files:
        crate = path.name.split("-")[0]
        if crate not in ("rustbox_primitives", "rustbox_primitive_core", "fARM64"):
            continue
        text = path.read_text()
        for pos, raw, body in bodies(text):
            sig = re.sub(r"::<impl at applets/primitives/src/[^>]+>", "", raw)
            name = sig[3:].split("(")[0]
            expected = ("fARM64" if name == "fp_misc_scalar_allowed" else "rustbox_primitive_core"
                        if name in parameters or name == "acl_tag_order" else "rustbox_primitives")
            if crate != expected:
                continue
            if name == "findutils::names" and "XargsExcl" not in sig:
                continue
            if name not in enums and name not in direct and name not in predicates:
                continue
            graph = instructions(body)
            proof = "classify_" + name.replace("::", "_")
            if name in predicates:
                condition = predicate(name, sig, graph, fields)
                tactic = "omega" if name.startswith("partitions::") else "simp <;> omega"
                params = "(x : Nat)"
                if "_2:" in parameters.get(name, ""):
                    params += " (flag : Prop)" if parameters[name].endswith("bool") else " (y : Nat)"
                    if parameters[name].endswith("bool"):
                        tactic = "by_cases h : flag <;> simp [h] <;> omega"
                source += f"theorem {proof} {params} : {condition} ↔ ({predicates[name]}) := by {tactic}\n"
                if name == "is_base64_char":
                    changed = instructions(body.replace("47_u8", "46_u8"))
                    bad = predicate(name, sig, changed, fields)
                    proofs.append("missing_slash")
                    source += f"theorem missing_slash (x : Nat) (h : x = 47) : ¬({bad}) ∧ ({predicates[name]}) := by omega\n"
            else:
                decode = lambda g: classifier(name, sig, g, arch, tables[path.stem], fields)
                op, answer, args = decode(graph)
                source += (f"theorem {proof} (key : Nat) : {op} key = {answer} :=\n"
                           f"  matches_spec {args} _ _ (by decide) (by decide) key\n")
                if name == "elf_machine_name":
                    bad, _, _ = decode(instructions(body.replace("ARM aarch64", "ARM arm32")))
                    proofs.append("wrong_arch")
                    source += f'theorem wrong_arch : {bad} 183 ≠ some "ARM aarch64" := by decide\n'
            proofs.append(proof)
            hits[path.name, text.count("\n", 0, pos)+1, raw] = "primitive_switch", proof
    if len(hits) != len(enums)+len(direct)+len(predicates) or len(set(proofs)) != len(hits)+2:
        raise ValueError(("incomplete classifier proof", proofs))
    dest = out / (arch + "-primitive-switch.lean")
    dest.write_text(source + "".join(f"#print axioms {n}\n" for n in proofs) + "end Checked\n")
    check_lean(dest, proofs)
    print(arch, len(hits), "classifiers and two disagreement witnesses")
    return hits
