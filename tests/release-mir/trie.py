"""Compare complete length/byte switches with independent token dictionaries."""
import re
from values import bodies, instructions, check_lean, here, quote


def flags(words):
    return dict.fromkeys(words.split(), "true")


def dates(words, start):
    names = words.split()
    return {key: f"{n}_i64" for n, word in enumerate(names, start) for key in (word, word[:3])}


core = "rustbox_primitive_core"
prim = "rustbox_primitives"
fold = {"month_from_name", "weekday_from_name", "ordinal_word", "rel_unit_from_name"}
specs = {
    ("rustbox_archive", "known"): flags("lsmod insmod rmmod modinfo modprobe depmod"),
    (prim, "is_hash_applet"): flags("sum cksum b2sum md5sum sha1sum sha224sum sha256sum sha384sum sha512sum"),
    (prim, "is_encode_applet"): flags("base32 base64 basenc"),
    (prim, "is_pseudo_fs"): flags("sysfs proc devpts cgroup cgroup2 pstore bpf tracefs debugfs securityfs mqueue hugetlbfs autofs nsfs"),
    (prim, "exclude_bit"): {k: f"{1<<i}_u32" for i, k in enumerate("compress tar elf text json encoding".split())},
    (prim, "from_name"): {k: "DfCol::"+k.title() for k in
                          "source fstype size used avail pcent itotal iused iavail ipcent file target".split()},
    (prim, "parse_binop"): {
        **{"-"+x: "BinOp::"+x.title() for x in "eq ne le lt ge gt nt ot ef".split()},
        **{x: "BinOp::"+y+"String" for x, y in zip(("=", "==", "!=", ">", "<"), ("Eq", "Eq", "Ne", "Gt", "Lt"))}},
    (prim, "parse_regextype"): {x: mode for mode, words in (
        ("GnuDefault", "emacs findutils-default"), ("PosixBasic", "grep sed ed posix-basic posix-minimal-basic"),
        ("PosixExtended", "awk gnu-awk egrep posix-awk posix-egrep posix-extended")) for x in words.split()},
    (core, "parse_quoting_style"): {k: "QuotingStyle::"+k.title().replace("-", "") for k in
        "literal shell shell-always shell-escape shell-escape-always c c-maybe escape locale clocale".split()},
    (core, "month_from_name"): {**dates("january february march april may june july august september october november december", 1), "sept": "9_i64"},
    (core, "weekday_from_name"): {**dates("sunday monday tuesday wednesday thursday friday saturday", 0),
                                 "tues": "2_i64", "thur": "4_i64", "thurs": "4_i64"},
    (core, "ordinal_word"): {x: f"{n}_i64" for n, x in enumerate(
        "last this first second third fourth fifth sixth seventh eighth ninth tenth eleventh twelfth".split(), -1)} | {"next": "1_i64"},
    (core, "rel_unit_from_name"): {x+s: f"(RelUnit::{unit}, {2 if x == 'fortnight' else 1}_i64)"
        for unit, words in (("Year", "year"), ("Month", "month"), ("Week", "week fortnight"), ("Day", "day"),
                            ("Hour", "hour hr"), ("Minute", "minute min"), ("Second", "second sec"))
        for x in words.split() for s in ("", "s")},
}


def tree(graph, name, ty):
    # Each length arm must test exactly that many successive bytes.
    start = int(name in fold)
    if start and graph[0] != ["_2 = [const 0_u8; 32];", "_4 = &mut _2;",
                              "_3 = lower32(move _1, move _4) -> [return: bb1, unwind unreachable];"]:
        raise ValueError(name)
    src, size = ("_3", "_5") if start else ("_1", "_2")
    if graph[start][0] != f"{size} = PtrMetadata(copy {src});" or graph[-1] != ["return;"]:
        raise ValueError(graph[start])
    done = f"goto -> bb{len(graph)-1};"
    option = ty.replace("Option<", "Option::<")+"::"
    miss = "false" if ty == "bool" else option+"None"
    fallback = start+1
    if graph[fallback] != [f"_0 = const {miss};", done]:
        raise ValueError(graph[fallback])
    seen = {len(graph)-1, fallback} | set(range(start))

    lengths = {}

    def branch(arms):
        rest = ".miss"
        for key, yes in reversed(sorted(arms)):
            rest = f"(.test {key} {yes} {rest})"
        return rest

    def walk(node, n=0, i=0):
        if node == fallback:
            return ".miss"
        if node in seen and (not n or i != n):
            raise ValueError(node)
        seen.add(node)
        block = graph[node][int(node == start):]
        if n and i == n:
            if len(block) == 2 and block[1] == done:
                if m := re.fullmatch(r"_0 = const "+re.escape(option)+r"Some\((.+)\);", block[0]):
                    return "(.hit "+quote(m[1])+")"
            raise ValueError(block)
        place = f"(*{src})[{i} of {n}]" if n else size
        if ty == "bool" and n and i+1 == n and len(block) == 3 and block[2] == done:
            if m := re.fullmatch(r"(_\d+) = no_retag copy "+re.escape(place)+r"; _0 = Eq\(copy \1, const (\d+)_u8\);", " ".join(block[:2])):
                return f'(.test {m[2]} (.hit "true") .miss)'
        m = re.fullmatch(r"switchInt\(copy "+re.escape(place)+r"\) -> \[((?:\d+: bb\d+, )+)otherwise: bb(\d+)\];", block[0])
        if len(block) != 1 or not m or n and int(m[2]) != fallback:
            raise ValueError(block)
        arms = [(int(x), int(y)) for x, y in re.findall(r"(\d+): bb(\d+)", m[1])]
        if len(dict(arms)) != len(arms) or not n and 0 in dict(arms):
            raise ValueError(arms)
        if n:
            return branch((key, walk(target, n, i+1)) for key, target in arms)
        for key, target in arms:
            if key in lengths:
                raise ValueError(key)
            lengths[key] = walk(target, key)
        walk(int(m[2]))

    walk(start)
    if len(seen) != len(graph):
        raise ValueError(name)
    return branch(lengths.items())


def validate(arch, files, out):
    hits, names = {}, set()
    proof = out / (arch+"-trie.lean")
    with proof.open("w") as lean:
        print((here/"trie.lean.in").read_text(), file=lean)
        for f in files:
            crate = f.name.split("-")[0]
            if crate not in {prim, core, "rustbox_archive"}:
                continue
            text = f.read_text()
            for pos, sig, body in bodies(text):
                m = re.fullmatch(r"fn (?:df::<impl at [^>]+>::)?(\w+)\(_1: &\[u8\]\) -> (.+) \{", sig)
                if not m or (crate, m[1]) not in specs:
                    continue
                name, ty = m.groups()
                if name in names:
                    raise ValueError(name)
                names.add(name)
                actual = tree(instructions(body), name, ty)
                words = specs[crate, name]
                entries = ", ".join(f"({[len(k), *k.encode()]}, {quote(words[k])})"
                                    for k in sorted(words, key=lambda k: (len(k), k)))
                print(f"def mir_{name} : Tree := {actual}\ndef spec_{name} : Table := [{entries}]\n"
                      f"theorem {name} (k : Key) : run mir_{name} k = spec_{name}.lookup k := by\n"
                      f"  rw [agrees, show entries mir_{name} = spec_{name} by decide +kernel]\n"
                      f"#print axioms {name}", file=lean)
                hits[f.name, text.count("\n", 0, pos)+1, sig] = "trie", name
    if len(hits) != len(specs):
        raise ValueError(set(name for _, name in specs)-names)
    check_lean(proof, ["agrees", *(name for _, name in hits.values())])
    return hits
