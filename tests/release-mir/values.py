"""Bind release value operations to declarations and Lean certificates."""
from collections import Counter, defaultdict
from functools import lru_cache
from pathlib import Path
import json
import re
import subprocess as sp

import fragments

here = Path(__file__).resolve().parent
root = here.parents[1]
quote = json.dumps


def declarations(path):
    data = {}
    for line in path.read_text().splitlines():
        if line.startswith("@"):
            table = data[Path(line[1:]).stem] = defaultdict(list)
            continue
        module, name, *fields = line.split("\t")
        table[module + name].append(fields)
    return data


def lookup(table, name, module=""):
    """Reject ambiguous short names, including imported type aliases."""
    for key in (module + name, name):
        if key in table:
            return table[key]
    hits = [v for k, v in table.items() if k.endswith("::" + name)]
    return hits[0] if len(hits) == 1 else []


@lru_cache(None)
def source(path):
    return (root / path).read_text().splitlines()


def derived(signature):
    # A method-local enum carries the enclosing impl span before its derive.
    signature = re.sub(r"<impl at [^>]+>::\w+::(?=<impl at )", "", signature)
    signature = (signature.replace("core::fmt::Formatter", "Formatter")
                 .replace(" -> core::result::Result<", " -> Result<")
                 .replace(" -> core::option::Option<", " -> Option<"))
    hit = re.fullmatch(r"fn ((?:\w+::)*)<impl at ([^:]+):(\d+):(\d+): \3:(\d+)>::"
                       r"(clone|eq|fmt|hash|default|assert_fields_are_eq|partial_cmp|cmp)\((.*)\) -> (.+) \{", signature)
    if not hit:
        return
    module, path, line, first, last, method, ty, result = hit.groups()
    if method == "default":
        if ty:
            return
        receiver = result
    else:
        if not ty.startswith("_1: &"):
            return
        ty = ty[5:]
        receiver = ty.split(", _2:")[0]
    if (ty, result) != {
        "cmp": (receiver + ", _2: &" + receiver, "core::cmp::Ordering"),
        "partial_cmp": (receiver + ", _2: &" + receiver, "Option<core::cmp::Ordering>"),
        "hash": (receiver + ", _2: &mut __H", "()"), "default": ("", receiver),
        "clone": (receiver, receiver), "eq": (receiver + ", _2: &" + receiver, "bool"),
        "fmt": (receiver + ", _2: &mut Formatter<'_>", "Result<(), core::fmt::Error>"),
        "assert_fields_are_eq": (receiver, "()")}[method]:
        return
    trait = {"cmp": "Ord", "partial_cmp": "PartialOrd", "default": "Default", "hash": "Hash", "clone": "Clone", "eq": "PartialEq", "fmt": "Debug", "assert_fields_are_eq": "Eq"}[method]
    token = source(path)[int(line)-1][int(first)-1:int(last)-1]
    if token.split("::")[-1] != trait:
        return
    return module, receiver.split("<")[0], method


def bodies(text):
    for match in re.finditer(r"^(fn [^\n]+ \{)\n(.*?)^}", text, re.M | re.S):
        header, body = match.groups()
        yield match.start(), header, body


def instructions(body, *, storage=False):
    prefix, sep, suffix = body.partition("    bb0: {")
    if not sep or any(not l.strip().startswith(("let ", "debug ", "scope ", "}"))
                      for l in prefix.splitlines() if l.strip()):
        return []
    rows = []
    start = 0
    code = sep + suffix
    for block in re.finditer(r"    bb(\d+): \{\n(.*?)    \}\n+", code, re.S):
        if block.start() != start or int(block[1]) != len(rows):
            return []
        start = block.end()
        rows.append([s for s in map(str.strip, block[2].splitlines())
                     if storage or not re.fullmatch(r"Storage(?:Live|Dead)\(_\d+\);", s)])
    return rows if start == len(code) else []


def constructor(sig, graph):
    head = re.fullmatch(r"fn ((?:\w+::)*[A-Z]\w*)\((.*)\) -> (.+) \{", sig)
    if not head or len(graph) != 1 or len(graph[0]) != 2 or graph[0][1] != "return;":
        return
    name, args, result = head.groups()
    argnums = re.findall(r"(?:^|, )_(\d+): ", args)
    n = len(argnums)
    if argnums != list(map(str, range(1, n+1))) or not n:
        return
    ty = result.split("<")[0]
    if not (name == ty or name.rpartition("::")[0] == ty):
        return
    hit = re.fullmatch(r"_0 = ((?:\w+::)*\w+)(?:::<.+>)?(::\w+)?\((move _\d+(?:, move _\d+)*)\);", graph[0][0])
    if hit:
        label = hit[1] + (hit[2] or "")
        slots = [int(i)-1 for i in re.findall(r"_(\d+)", hit[3])]
        return "ctor", f".ctor {quote(name)} {n}", f".build {quote(label)} {slots}"


def aggregate(name, fields, graph, method):
    """Track call results and copied projections into the final record."""
    if graph[-1][-1:] != ["return;"]:
        return
    slots, refs, phantom = {}, {}, {}
    for i, block in enumerate(graph):
        last = i == len(graph)-1
        if len(block) < 1 + last:
            return
        for line in block[:(-2 if last else -1)]:
            proj = re.fullmatch(r"(_\d+) = (&|copy )\(\(\*_1\)\.(\d+): (.+)\);", line)
            if method != "clone" or not proj or proj[1] in slots or proj[1] in refs:
                return
            if proj[2] == "&":
                refs[proj[1]] = int(proj[3]), proj[4]
            else:
                slots[proj[1]] = int(proj[3])
        if last:
            break
        edge = f" -> [return: bb{i+1}, unwind unreachable];"
        if not block[-1].endswith(edge):
            return
        call = block[-1][:-len(edge)]
        if method == "default":
            hit = re.fullmatch(r"(_\d+) = <.+ as (?:core::default::)?Default>::default\(\)", call)
            if not hit or hit[1] in slots:
                return
            slots[hit[1]] = i
        else:
            hit = re.fullmatch(r"(_\d+) = <(.+) as (?:core::clone::)?Clone>::clone\(move (_\d+)\)", call)
            if not hit or hit[1] in slots or hit[1] in refs or hit[3] not in refs:
                return
            slots[hit[1]], ty = refs.pop(hit[3])
            # rustc materializes the unique value instead of moving the clone result.
            if ty == "core::marker::"+hit[2] and hit[2].startswith("PhantomData<"):
                phantom[hit[2]] = hit[1]
    if refs:
        return
    style, *labels = fields
    if not labels or len(slots) != len(labels):
        return
    make = re.fullmatch(r"_0 = ((?:\w+::)*\w+)(?:::<.*>)?(?: \{ (.*) \}|\((.*)\));", graph[-1][-2])
    if not make or (style == "named") != (make[2] is not None):
        return
    args, used = [], set()
    for i, arg in enumerate((make[2] or make[3]).split(", ")):
        if z := re.fullmatch(r"(\w+): const ZeroSized: (PhantomData<.+>)", arg):
            if z[2] not in phantom:
                return
            arg = f"{z[1]}: move {phantom[z[2]]}"
        m = re.fullmatch(r"(?:(\w+): )?(?:copy|move) (_\d+)", arg)
        if not m or (style == "named") != bool(m[1]) or m[2] not in slots or m[2] in used:
            return
        args.append((quote(m[1] or str(i)),slots[m[2]]))
        used.add(m[2])
    if used == slots.keys():
        return "record_" + method, f".assemble {quote(name)} {quote(labels)}", \
            f".construct {quote(make[1].split('::')[-1])} {pairs(args)}"


def hash_calls(graph, count=None):
    """Require each request to use the original hasher, in sequence."""
    if graph[-1] != ["return;"] or len(graph) < 2:
        return
    order = []
    for i, block in enumerate(graph[:-1]):
        if len(block) < 2:
            return
        hit = re.fullmatch(r"_\d+ = <.+ as (?:core::hash::)?Hash>::hash::<__H>\(move (_\d+), (copy|move) _2\) -> "
                           r"\[return: bb(\d+), unwind unreachable\];", block[-1])
        if not hit or int(hit[3]) != i+1 or hit[2] == "move" and i+2 != len(graph):
            return
        if count is None:
            if len(graph) == 2 and block[:-1] == ["_3 = discriminant((*_1));", hit[1] + " = &_3;"]:
                return "tag_hash", ".tagHash", ".hashTag"
            return
        m = re.fullmatch(r"(_\d+) = &\(\(\*_1\)\.(\d+): .+\);", block[0])
        if len(block) != 2 or not m or m[1] != hit[1]:
            return
        order.append(int(m[2]))
    return "record_hash", f".recordHash {count}", f".hashFields {order}"


def payload_enum(sig, graph, decl, method, text):
    """Follow a distinct linear chain for each variant, including shared returns."""
    if method not in ("clone","fmt","hash") or not all(tag for _,tag,_ in decl):
        return
    variants = {int(tag): (name,fields.split()) for name,tag,fields in decl}
    if len(variants) != len(decl):
        return
    seen, expected, actual = set(), [], []
    if len(variants) == 1 and method != "hash":
        branches = [(next(iter(variants)), 0)]
    else:
        start = int(method == "hash")
        if start and graph[0] != ["_3 = discriminant((*_1));", "_5 = &_3;",
                "_4 = <isize as Hash>::hash::<__H>(move _5, copy _2) -> [return: bb1, unwind unreachable];"]:
            return
        if len(graph) <= start or not graph[start]:
            return
        *prefix, edge = graph[start]
        switch = re.fullmatch(r"switchInt\((?:move|copy) (_\d+)\) -> \[((?:\d+: bb\d+, )+)otherwise: bb(\d+)\];", edge)
        if not switch or (prefix != [switch[1]+" = discriminant((*_1));"] and
                          not (start and not prefix and switch[1] == "_3")):
            return
        arms = [(int(t),int(b)) for t,b in re.findall(r"(\d+): bb(\d+)", switch[2])]
        targets, default = dict(arms), int(switch[3])
        if len(targets) != len(arms) or targets.keys() - variants.keys():
            return
        seen.update(range(start+1))
        if targets.keys() == variants.keys() and graph[default] == ["unreachable;"]:
            seen.add(default)
        branches = [(tag, targets.get(tag,default)) for tag in variants]
    for tag, i in sorted(branches):
        name, fields = variants[tag]
        path, blocks, lines = set(), [], []
        while i not in path and 0 <= i < len(graph):
            seen.add(i)
            path.add(i)
            block = graph[i]
            if not block:
                return
            for line in block:
                if line.startswith("// DBG: "):
                    continue
                lines.append(line.replace("((*_1) as " + name + ")", "(*_1)"))
            if not lines:
                return
            if lines[-1] == "return;":
                blocks.append(lines)
                break
            if goto := re.fullmatch(r"goto -> bb(\d+);", lines[-1]):
                i = int(goto[1])
                lines.pop()
                continue
            call = re.fullmatch(r"(.+) -> \[return: bb(\d+), unwind unreachable\];", lines[-1])
            if not call:
                return
            lines[-1] = f"{call[1]} -> [return: bb{len(blocks)+1}, unwind unreachable];"
            blocks.append(lines)
            lines, i = [], int(call[2])
        else:
            return
        if method == "hash":
            count = len(fields)-1
            order = "[]"
            if blocks != [["return;"]]:
                if not (hashed := hash_calls(blocks, count)):
                    return
                order = hashed[2].removeprefix(".hashFields ")
            result = method, f".payloadHash {count}", f".hashVariant {order}"
        elif method == "fmt":
            result = record_debug(sig, name, fields, blocks, text, derived(sig)[1])
        elif fields == ["unit"]:
            if len(blocks) != 1 or len(blocks[0]) != 2:
                return
            unit = re.fullmatch(r"_0 = (?:const )?(?:\w+::)+(?:(?:<.*>)::)?(\w+);",blocks[0][0])
            if not unit:
                return
            result = method, f".assemble {quote(name)} []", f".construct {quote(unit[1])} []"
        else:
            # Generic arguments can occur before the variant name.
            blocks[-1][-2] = re.sub(r"^_0 = ([\w:]+)::<[^>]+>::", r"_0 = \1::", blocks[-1][-2])
            result = aggregate(name, fields, blocks, method)
        if not result:
            return
        expected.append((tag,result[1]))
        actual.append((tag,result[2]))
    if len(seen) == len(graph):
        return "payload_" + method, pairs(expected), pairs(actual)


# Public method names that differ from their declaration's field names.
# Keep these independent of the projection number in the implementation.
accessors = {
    "Sys": {"getuid": "real_uid", "geteuid": "uid", "getgid": "real_gid", "getegid": "gid"},
    "Disk": {"size": "1", "logical_sector": "2"},
    "File": {"as_raw_fd": "0"}, "Permissions": {"mode": "0"}, "Path": {"as_ref": "0"},
    "LockedDisk": {"disk": "0"}, "View": {"deref_mut": "sys"}, "Files": {"deref_mut": "sys"},
    "ZipSliceArchive": {"get_ref": "data", "into_inner": "data"},
    "ZipSliceEntry": {"claim_verifier": "verifier"}, "ZipDataDescriptor": {"crc32": "crc"},
    "ZipFileHeaderRecord": {"file_path": "file_name", "external_attributes": "external_file_attrs",
                            "comment": "file_comment"},
    "EndOfCentralDirectory": {"tail_eocd_offset": "eocd_offset", "entries": "num_entries",
                              "directory_offset": "central_dir_offset"},
    "ExtraFields": {"remaining_bytes": "data"}, "Error": {"into_kind": "inner"},
    "EntryMode": {"value": "0"}, "EntryFlags": {"bits": "0"}, "ZipStr": {"as_bytes": "0"},
    "DosDateTime": {"packed_time": "time", "packed_date": "date"},
    "BitReader": {"position": "bit_pos", "bits_available": "nbits"},
    "BitWriter": {"pending_bits": "nbits"}, "Decoder": {"position": "pos", "in_final_block": "last_block"},
    "BufSink": {"overflowed": "overflow"}, "Entry": {"pax_records": "pax"},
    "State": {"deref": "fields", "deref_mut": "fields"},
    "ElfBytes": {"segments": "phdrs", "section_headers": "shdrs"}, "Dyn": {"d_ptr": "d_un", "d_val": "d_un"},
    "Tls13ClientStream": {"get_ref": "io"}, "FxHasher": {"finish": "hash"},
    "SliceLexer": {"as_slice": "slice"}, "Token": {"as_str": "0"},
}


def accessor(sig, graph, table):
    if len(graph) != 1 or len(graph[0]) != 2 or graph[0][1] != "return;":
        return
    head = re.fullmatch(r"fn ((?:\w+::)*)<impl at [^>]+>::(\w+)\(_1: (&(?:mut )?)?([\w:]+)"
                        r"(?:<[^()]*>)?\) -> [^()]+ \{", sig)
    if not head:
        return
    module, method, borrow, ty = head.groups()
    origin = r"\(\*_1\)" if borrow else "_1"
    hit = re.fullmatch(r"_0 = (?:(?:no_retag )?copy |move |&(?:mut )?)\(" + origin + r"\.(\d+): .+\);", graph[0][0])
    if not hit:
        return
    decl = lookup(table, ty, module)
    if len(decl) != 1 or len(decl[0]) != 1:
        return
    style, *labels = decl[0][0].split()
    name = ty.split("::")[-1]
    label = accessors.get(name, {}).get(method, method)
    if style == "tuple" and labels == ["0"] and method in ("as_u8", "as_u16", "to_f64"):
        label = "0"
    if name in ("FmtFormatter", "GnuFormatter") and method in ("options", "options_mut"):
        label = "opts"
    if name.startswith("Zip") and method in ("compressed_size_hint", "uncompressed_size_hint"):
        label = method.removesuffix("_hint")
    if label in labels:
        return "accessor", f".field {labels.index(label)}", f".project {hit[1]}"


def setter(sig, graph, table):
    if len(graph) != 1 or len(graph[0]) not in (2, 3) or graph[0][-1] != "return;":
        return
    head = re.fullmatch(r"fn ((?:\w+::)*)<impl at [^>]+>::(\w+)\(_1: (&mut )?([\w:]+)"
                        r"(?:<'_>)?, _2: (\w+)\) -> (.+) \{", sig)
    if not head:
        return
    module, method, borrow, ty, arg, result = head.groups()
    if result != (borrow or "") + ty and not (borrow and result == "()"):
        return
    origin = r"\(\*_1\)" if borrow else "_1"
    store = re.fullmatch(r"\(" + origin + r"\.(\d+): (?:\w+::)*" + arg + r"\) = copy _2;", graph[0][0])
    if not store or len(graph[0]) == 3 and graph[0][1] not in ("_0 = copy _1;", "_0 = move _1;"):
        return
    decl = lookup(table, ty, module)
    if len(decl) != 1 or len(decl[0]) != 1:
        return
    labels = decl[0][0].split()[1:]
    label = {("EncodeState", "set_content_checksum"): "checksum", ("Instruction", "set_alias"): "mnemonic"}.get(
        (ty, method), method.removeprefix("set_").removeprefix("with_"))
    if label in labels:
        return ("setter", f".update {labels.index(label)} {str(result != '()').lower()}",
                f".store {store[1]} {str(len(graph[0]) == 3).lower()}")


def function_contract(sig, table, key):
    """Resolve a unique expanded declaration for the MIR owner, name and arity."""
    head = re.fullmatch(r"fn (?:\w+::)*(<impl at [^>]+>::)?(\w+)\((.*)\) -> (.+) \{", sig)
    if not head:
        return
    impl, name, params, result = head.groups()
    arity = len(re.findall(r"(?:^|, )_\d+: ", params))
    owner = ""
    if impl:
        ty = re.match(r"_1: (?:&(?:mut )?)?((?:\w+::)*\w+)", params)
        if name in ("new", "default"):
            ty = re.match(r"((?:\w+::)*\w+)", result)
        if not ty:
            return
        owner = ty[1].split("::")[-1]
    candidates = table.get(f"{key}{owner}/{name}/{arity}", [])
    if len(candidates) != 1 or not candidates[0][0]:
        return
    return candidates[0], arity


def delegation(sig, graph, table):
    # The shared SVE destination has a stronger arithmetic proof in bit_fields.
    if sig == "fn zd_of(_1: u32) -> u32 {":
        return
    if entry := function_contract(sig, table, "$call"):
        return relay(entry[0], graph, entry[1])


def relay(want, graph, arity):
    if len(graph) != 2 or graph[1] != ["return;"] or len(graph[0]) != 1:
        return
    hit = re.fullmatch(r"_0 = ([\w:]+)\((.*)\) -> \[return: bb1, unwind unreachable\];", graph[0][0])
    if not hit:
        return
    name, *args = want
    actual = hit[1]
    # rustc shortens unambiguous paths. Preserve every printed qualifier.
    if name.endswith("::" + actual):
        actual = name
    elif actual.endswith("::" + name):
        name = actual
    if name != actual:
        return
    operands = []
    items = [hit[2]] if '"' in hit[2] else hit[2].split(", ") if hit[2] else []
    for arg in items:
        if m := re.fullmatch(r"(?:move|copy) _(\d+)", arg):
            if not 1 <= int(m[1]) <= arity:
                return
            operands.append("#" + m[1])
        elif m := re.fullmatch(r"const (\d+)_[iu](?:8|16|32|64|128|size)|const (true|false)", arg):
            operands.append(m[1] or m[2])
        elif re.fullmatch(r'const ' + fragments.literal_text, arg):
            operands.append(arg[6:])
        else:
            return

    def plan(xs):
        return "[" + ", ".join(".inl " + x[1:] if x.startswith("#") else ".inr " + quote(x) for x in xs) + "]"

    return "delegate", f".forward {quote(name)} {plan(args)}", f".invoke {quote(actual)} {plan(operands)}"


def read(sig, graph, table, text, paired):
    if not graph:
        return
    if "core::fmt::Formatter" in sig:
        graph = [[line.replace("core::fmt::Formatter::", "Formatter::") for line in block] for block in graph]
    if field := accessor(sig, graph, table) or setter(sig, graph, table):
        return field
    if paired:
        return constructor(sig, graph)
    if "closure@" in sig:
        return closure(sig, graph, table, text)
    info = derived(sig)
    if not info:
        return delegation(sig, graph, table)
    module, ty, method = info
    if method == "assert_fields_are_eq" and graph == [["return;"]] and sig.endswith(") -> () {"):
        return "marker", ".marker", ".retUnit"
    if method == "clone" and graph in ([["_0 = copy (*_1);", "return;"]],
                                       [["_0 = no_retag copy (*_1);", "return;"]]):
        return "clone", ".clone", ".copySelf"
    if method == "partial_cmp":
        if len(graph) != 2 or len(graph[0]) != 1 or len(graph[1]) != 2 or graph[1][-1] != "return;":
            return
        call = re.fullmatch(r"_3 = <(.+) as (?:core::cmp::)?Ord>::cmp\(move _([12]), move _([12])\) -> "
                            r"\[return: bb1, unwind unreachable\];", graph[0][0])
        if (call and sig.split(" -> ")[0].endswith(f"(_1: &{call[1]}, _2: &{call[1]})")
                and re.fullmatch(r"_0 = (?:core::option::)?Option::<core::cmp::Ordering>::Some\(move _3\);",graph[1][0])):
            return "partial_order", ".partialOrder", ".delegateOrd " + " ".join(
                "false" if arg=="1" else "true" for arg in call.groups()[1:])
        return
    decl = lookup(table, ty, module)
    if not decl and method == "default" and module and ty.startswith(module):
        # A local type in a function carries the function qualifier only in MIR.
        decl = lookup(table, ty.removeprefix(module))
    if not decl:
        return
    if method == "default" and len(decl[0]) == 3 and len(graph) == 1:
        defaults = lookup(table, ty+"#default", module)
        hit = re.fullmatch(r"_0 = (?:const )?"+re.escape(ty)+r"::(\w+); return;", " ".join(graph[0]))
        if hit and len(defaults) == 1 and any(v[0] == defaults[0][0] and v[2] == "unit" for v in decl):
            return "variant_default", f".assemble {quote(defaults[0][0])} []", f".construct {quote(hit[1])} []"
    if all(len(v) == 3 and v[2] == "unit" for v in decl):
        if method == "hash":
            return hash_calls(graph)
        if method == "eq" and len(graph) == 1:
            hit = re.fullmatch(r"_3 = discriminant\(\(\*_(1|2)\)\); _4 = discriminant\(\(\*_(1|2)\)\); "
                               r"_0 = Eq\(copy _3, copy _4\); return;", " ".join(graph[0]))
            if hit:
                return "tags", ".tags", ".compare " + " ".join("false" if x == "1" else "true" for x in hit.groups())
        if method == "fmt":
            return enum_debug(decl, graph)
    if len(decl[0]) == 3:
        return payload_enum(sig, graph, decl, method, text)
    if len(decl) == 1 and len(decl[0]) == 1:
        fields = decl[0][0].split()
        if method in ("default","clone"):
            if fields == ["unit"] and graph == [["return;"]]:
                return "unit_"+method, f".assemble {quote(ty)} []", f".construct {quote(ty)} []"
            return aggregate(ty.split("::")[-1], fields, graph, method)
        if method == "hash":
            if fields == ["unit"] and graph == [["return;"]]:
                return "record_hash", ".recordHash 0", ".hashFields []"
            return hash_calls(graph, len(fields)-1)
        if method == "fmt":
            return record_debug(sig, ty.split("::")[-1], fields, graph, text)
        if method == "eq":
            return record_equal(len(fields)-1, graph)


def scan(path, table, controls):
    text = path.read_text()
    functions = list(bodies(text))
    counts = Counter(sig for _, sig, _ in functions)
    line, previous = 1, 0
    for i, (offset, sig, body) in enumerate(functions):
        line += text.count("\n", previous, offset)
        previous = offset
        is_ctfe = text.endswith("// MIR FOR CTFE\n", 0, offset)
        # A single macro expansion span can generate many impls with the
        # same printed name. Bind constants to the enclosing function only.
        end = functions[i+1][0] if i+1 < len(functions) else len(text)
        result = read(sig, instructions(body), table, text[offset:end], counts[sig] == 2)
        if result and result[0] not in controls:
            changed = perturb(result, sig, body, table, text[offset:end], counts[sig] == 2)
            if changed:
                controls[result[0]] = changed
        yield line, sig, is_ctfe, result


def pairs(xs):
    return "[" + ",".join(f"({a},{b})" for a, b in xs) + "]"


def enum_debug(decl, graph):
    n = len(decl)
    if (not all(tag for _,tag,_ in decl) or len(graph) != n+4 or len(graph[0]) != 2
            or graph[0][0] != "_4 = discriminant((*_1));" or graph[1] != ["unreachable;"]
            or graph[-2:] != [[f"_0 = Formatter::<'_>::write_str(move _2, move _3) -> [return: bb{n+3}, unwind unreachable];"], ["return;"]]):
        return
    branch = re.fullmatch(r"switchInt\(move _4\) -> \[((?:\d+: bb\d+, )+)otherwise: bb1\];", graph[0][1])
    if not branch:
        return
    actual = []
    for tag, block in re.findall(r"(\d+): bb(\d+)", branch[1]):
        if not 2 <= int(block) < n+2:
            return
        name = re.fullmatch(r'_3 = const "(\w+)"; goto -> bb'+str(n+2)+r";", " ".join(graph[int(block)]))
        if not name:
            return
        actual.append((int(tag),quote(name[1])))
    expected = sorted((int(tag),quote(name)) for name,tag,_ in decl)
    return "enum_debug", ".variants " + pairs(expected), ".dispatch " + pairs(sorted(actual))


def promoted(sig, text, index):
    label = sig.split("(",1)[0][3:] + f"::promoted[{index}]"
    hits = list(re.finditer("^const " + re.escape(label) + r": &\[&str; \d+\] = \{\n(.*?)^}", text, re.M | re.S))
    if len(hits) != 1:
        return
    blocks = instructions(hits[0][1])
    if len(blocks) != 1 or blocks[0][-2:] != ["_0 = &_1;", "return;"]:
        return
    names = {}
    for line in blocks[0][:-3]:
        if m := re.fullmatch(r'(_\d+) = const "(\w+)";', line):
            names[m[1]] = m[2]
        elif m := re.fullmatch(r'(_\d+) = &\(\*(_\d+)\);', line):
            names[m[1]] = names[m[2]]
        else:
            return
    if a := re.fullmatch(r"_1 = \[(.*)\];", blocks[0][-3]):
        result = []
        for arg in a[1].split(", "):
            if m := re.fullmatch(r'const "(\w+)"', arg):
                result.append(m[1])
            elif m := re.fullmatch(r'move (_\d+)', arg):
                result.append(names[m[1]])
            else:
                return
        return result


def record_debug(sig, name, fields, graph, text, owner_type=None):
    if len(graph) != 2 or graph[1] != ["return;"]:
        return
    style, *labels = fields
    if style == "unit":
        m = re.fullmatch(r"""_0 = Formatter::<'_>::write_str\(move _2, const "(\w+)"\) -> \[return: bb1, unwind unreachable\];""", " ".join(graph[0]))
        if m:
            return "unit_debug", f".unitName {quote(name)}", f".literal {quote(m[1])}"
        return
    call = re.fullmatch(r"""_0 = Formatter::<'_>::debug_(tuple|struct)_field([1-5]|s)_finish\(move _2, const "(\w+)", (.+)\) -> \[return: bb1, unwind unreachable\];""", graph[0][-1])
    if not call:
        return
    # Track borrowed projections through reborrows and Debug coercions.
    refs, debug, arrays, strings = {}, {}, {}, {}
    for line in graph[0][:-1]:
        if m := re.fullmatch(r"(_\d+) = &\(\(\*_1\)\.(\d+): .+\);", line):
            refs[m[1]] = int(m[2])
        elif m := re.fullmatch(r"(_\d+) = &(_\d+);", line):
            if m[2] in refs:
                refs[m[1]] = refs[m[2]]
            elif m[2] in arrays:
                arrays[m[1]] = arrays[m[2]]
            else:
                return
        elif m := re.fullmatch(r"(_\d+) = copy (_\d+) as &dyn core::fmt::Debug \(PointerCoercion\(Unsize, Implicit\)\);", line):
            debug[m[1]] = refs[m[2]]
        elif m := re.fullmatch(r"(_\d+) = \[(copy _\d+(?:, copy _\d+)*)\];", line):
            arrays[m[1]] = [debug[x] for x in re.findall(r"_\d+", m[2])]
        elif m := re.fullmatch(r"(_\d+) = copy (_\d+) as &\[&dyn core::fmt::Debug\] \(PointerCoercion\(Unsize, Implicit\)\);", line):
            arrays[m[1]] = arrays[m[2]]
        elif m := re.fullmatch(r"(_\d+) = const <.+ as core::fmt::Debug>::fmt::promoted\[(\d+)\] as &\[&str\] \(PointerCoercion\(Unsize, Implicit\)\);", line):
            owner = line.split("const <",1)[1].split(" as core::fmt::Debug>")[0].split("<")[0]
            if owner.split("::")[-1] != (owner_type or name).split("::")[-1]:
                return
            strings[m[1]] = promoted(sig, text, m[2])
        else:
            return
    kind = "named" if call[1] == "struct" else "tuple"
    args = call[4].split(", ")
    if call[2] == "s":
        if kind != "named" or len(args) != 2 or not all(re.fullmatch(r"move _\d+", s) for s in args):
            return
        printed, indexes = strings[args[0][5:]], arrays[args[1][5:]]
        if not printed or len(printed) != len(indexes):
            return
    else:
        n = int(call[2])
        if kind == "named":
            if not all(re.fullmatch(r'const "\w+"', s) for s in args[::2]):
                return
            printed, args = [s[7:-1] for s in args[::2]], args[1::2]
        else:
            printed = list(map(str,range(n)))
        if len(args) != n or len(printed) != n or not all(re.fullmatch(r"move _\d+", s) for s in args):
            return
        indexes = [debug[s[5:]] for s in args]
    spec = f".record .{style} {quote(name)} {quote(labels)}"
    plan = f".debug .{kind} {quote(call[3])} " + pairs(zip(map(quote,printed), indexes))
    return "record_debug", spec, plan


controls_required = {
    "flag", "literal_set", "variant", "success", "project",
    "cast", "strip", "bytes_equal", "literal_copy", "delegate", "file_kind", "captured", "threshold", "membership", "format", "errno", "accessor", "setter", "partial_order",
    "variant_default", "byte", "record_debug", "ctor", "tags", "enum_debug", "increment",
    "message", "payload_clone", "record_clone", "record_default", "record_hash", "payload_fmt",
}


def generate(deps, table, dest):
    results, proofs, ctfe, controls = {}, {}, set(), {}
    # st_mode follows st_nlink on x86_64 and precedes it on ARM64.
    libc, = (decl for name, decl in table.items() if name.startswith("libc-"))
    stat_name = deps.parents[1].name.split("-")[0] + "::stat"
    stat, = libc[stat_name]
    index = stat[0].split()[1:].index("st_mode")
    for path in sorted(deps.glob("*.mir")):
        # Bind only the fully qualified target stat. Never infer layout
        # from an unqualified name or the host architecture.
        table[path.stem]["libc::" + stat_name] = [stat]
        table[path.stem]["$mode"] = index
        for line, sig, constant, result in scan(path, table[path.stem], controls):
            key = path.name, line, sig
            if constant:
                ctfe.add(key)
            if result:
                family, spec, code = result
                proof = proofs.setdefault((spec, code), f"value_{len(proofs)}")
                results[key] = family, proof
    with dest.open("w") as out:
        out.write((root / "proofs/ValueMir.lean").read_text())
        out.write("\nnamespace Checked\nopen ValueMir\nset_option autoImplicit false\n")
        for (s, c), name in proofs.items():
            if s.startswith("["):
                out.write(f"theorem {name} {{α β : Type}} (x : Input α β) :\n"
                          f"    byTag x run {c} = byTag x expected {s} := switchSound _ _ (by rfl) (by decide +kernel) x\n")
                continue
            if s.startswith(".recordEq "):
                out.write(f"theorem {name} {{α β : Type}} (x : Input α β) : run x ({c}) = expected x ({s}) := "
                          "compareAll _ _ (by decide +kernel) x\n")
                continue
            out.write(f"theorem {name} {{α β : Type}} (x : Input α β) (h : wellFormed x ({s})) :\n"
                      f"    run x ({c}) = expected x ({s}) := sound _ _ (by rfl) x h\n")
        if set(controls) != controls_required:
            raise ValueError(("missing negative tests", controls))
        for kind, (spec, code, args) in controls.items():
            name = "value_" + kind
            proofs[spec, code] = name
            call = "byTag x run" if kind.startswith("payload_") else "run x"
            want = "byTag x expected" if kind.startswith("payload_") else "expected x"
            lhs = 256 if kind == "cast" else 0
            out.write(f"theorem {name} : let x : Input Nat Nat := ⟨0,9,{args},id,Bool.toNat,fun _ => false,fun _ => 0,0,0,fun _ h => h.elim id id,fun l r => compare l r,\"arg\",.ok 0,{lhs},1,[48,88]⟩\n"
                      f"    {call} ({code}) ≠ {want} ({spec}) := by decide +kernel\n")
        for name in proofs.values():
            out.write(f"#print axioms {name}\n")
        out.write("end Checked\n")
    return results, proofs, ctfe


def mode_test(arg, expr, ty, graph, table):
    """Compare the Linux file-type nibble, using the target's stat declaration."""
    if not re.fullmatch(r"\w+", arg) or not ty or not re.fullmatch(r"&?(?:libc::(?:\w+::)?)?stat", ty):
        return
    source = re.match(rf"\(?{re.escape(arg)}\.st_mode & (?:libc::S_IFMT|0o170000)\)? "
                      r"(==|!=) (libc::S_IF(?:REG|LNK|DIR|IFO)|0o[0-7]{6})\s*[,)]", expr)
    if not source:
        return
    kind = source[2]
    tag = (int(kind, 8) // 4096 if kind.startswith("0o") else
           {"REG": 8, "LNK": 10, "DIR": 4, "IFO": 1}[kind[-3:]])
    if kind.startswith("0o") and int(kind, 8) != tag * 4096:
        return
    index = table["$mode"]
    base = r"\(\*_2\)" if ty.startswith("&") else "_2"
    ops = re.fullmatch(rf"_4 = copy \({base}\.{index}: u32\); "
                       r"_3 = BitAnd\(move _4, const (\d+)_u32\); "
                       r"_0 = (Eq|Ne)\(move _3, const (\d+)_u32\); return;", " ".join(graph[0]))
    if ops:
        return ("file_kind", f".fileKind {str(source[1]=='==').lower()} {tag}",
                f".masked {str(ops[2]=='Eq').lower()} {ops[1]} {ops[3]}")


def captured(binding, expr, ty, graph, text, table):
    """One integer argument (or a field of it) and one borrowed integer capture."""
    if not ty or len(graph) != 1 or graph[0][-1:] != ["return;"] or len(graph[0]) < 4:
        return
    bind = re.fullmatch(r"(&{0,2})(\w+)", binding)
    spec = re.match(r"([\w.]+|\*+\w+) (==|!=|>=|<=|>|<) ([\w.]+|\*+\w+)\s*[,)]", expr)
    op = re.fullmatch(r"_0 = (Eq|Ne|Lt|Le|Gt|Ge)\((?:move|copy) (_\d+), (?:move|copy) (_\d+)\);",
                      graph[0][-2])
    if not bind or not spec or not op:
        return
    captures = re.findall(r"^    debug (\w+) => \(\*(\((?:\(\*_1\)|_1)\.0: &([ui](?:8|16|32|64|128|size))\))\);$",
                          text.split("    bb0:", 1)[0], re.M)
    if len(captures) != 1:
        return
    name, place, scalar = captures[0]
    # The debug name of a disjoint field capture uses double underscores.
    sides = [spec[i].replace(".", "__") == name for i in (1, 3)]
    depth = ty.count("&", 0, 2)
    if sides.count(True) != 1 or depth < len(bind[1]) or name == bind[2]:
        return
    rev = sides[0]
    arg = spec[3 if rev else 1]
    if arg.startswith(bind[2] + "."):
        owner = ty[depth:].split("<")[0]
        label = arg.split(".", 1)[1]
        if ty[depth:].startswith("(") and label.isdecimal():
            field = int(label)
        else:
            decl = lookup(table, owner)
            if len(decl) != 1 or len(decl[0]) != 1 or label not in (labels := decl[0][0].split()[1:]):
                return
            field = labels.index(label)
    elif ty[depth:] == scalar and arg == "*" * (depth - len(bind[1])) + bind[2]:
        field = None
    else:
        return
    # Keep register identity through reborrows. Reject extra instructions.
    regs = {"_2": depth}
    used_capture = False
    for ins in graph[0][:-2]:
        load = re.fullmatch(r"(_\d+) = (?:no_retag )?copy (.+);", ins)
        if not load or load[1] in regs or int(load[1][1:]) < 3:
            return
        dst, src = load.groups()
        if src == place and not used_capture:
            regs[dst] = "borrow"
            used_capture = True
        elif m := re.fullmatch(r"\(\*(_\d+)\)", src):
            origin = regs.get(m[1])
            if origin == "borrow":
                regs[dst] = "capture"
            elif isinstance(origin, int) and origin > 0:
                regs[dst] = origin - 1
            else:
                return
        elif field is not None and (m := re.fullmatch(
                rf"\((?:\(\*(_\d+)\)|(_\d+))\.{field}: {scalar}\)", src)):
            if regs.get(m[1] or m[2]) != int(bool(m[1])):
                return
            regs[dst] = "field"
        else:
            return
    operands = [regs.get(v) for v in op.groups()[1:]]
    if "capture" not in operands or ("field" if field is not None else 0) not in operands:
        return
    if scalar.startswith("i") and (spec[2] not in ("==", "!=") or op[1] not in ("Eq", "Ne")):
        return
    rel = {"==":"eq", "!=":"ne", ">":"gt", "<":"lt", ">=":"ge", "<=":"le"}[spec[2]]
    return ("captured", f".related .{rel} {str(rev).lower()}",
            f".compareInt .{op[1].lower()} {str(operands[0] == 'capture').lower()}")


def closure(sig, graph, table, text):
    """Bind a whole one-line closure body to its argument at the source span."""
    hit = re.search(r"::\{closure#\d+\}\(_1: (?:&(?:mut )?)?\{closure@([^:]+):(\d+):(\d+): \2:(\d+)\}"
                    r"(?:, _2: (.+))?\) -> (.+) \{$", sig)
    if not hit:
        return
    path, line, first, last, ty, result = hit.groups()
    row = source(path)[int(line)-1]
    bind = row[int(first)-1:int(last)-1]
    if not bind.startswith("|") or not bind.endswith("|"):
        return
    arg = bind[1:-1]
    expr = row[int(last)-1:].lstrip()

    # _1 is the closure environment. Forward only parameters and literals.
    if re.fullmatch(r"(?:\w+(?:, \w+)*)?", arg):
        bindings = arg.split(", ") if arg else []
        call = re.match(r'([\w:]+)\(("(?:[ -!#-\[\]-~]|\\.)*"|[\w, ]*)\)\s*[,)]', expr)
        if call:
            args = call[2]
            items = [args] if args.startswith('"') else args.split(", ") if args else []
            want = [call[1]]
            for item in items:
                if item != "_" and item in bindings:
                    want.append("#" + str(1 + bindings.index(item)))
                elif item.isdecimal() or item in ("true", "false") or item.startswith('"'):
                    want.append(item)
                else:
                    break
            else:
                if direct := relay(want, graph, 1 + len(bindings)):
                    return direct

    if arg == "_" and len(graph) == 3 and graph[1] == ["drop(_2) -> [return: bb2, unwind unreachable];"]:
        # The call observes the ambient errno before argument cleanup.
        if re.match(r"errno\(\)\s*[,)]", expr):
            return relay(["errno"], [graph[0], graph[2]], 2)
    if result == "bool":
        if len(graph) == 1 and (kind := mode_test(arg, expr, ty, graph, table)):
            return kind
        if comparison := captured(arg, expr, ty, graph, text, table):
            return comparison
        if predicate := fragments.predicate(arg, expr, ty, graph):
            return predicate
    if part := fragments.read(arg, expr, ty, result, graph, text):
        return part

    def whole(s):
        return re.match(re.escape(s) + r"\s*[,)]", expr)

    if result == "&str" and arg in ("","_") and (ops := fragments.straight(graph)):
        text = re.match(r'"([ -!#-\[\]-~]*)"\s*[,)]', expr)
        actual = re.fullmatch(r'_0 = const "([ -!#-\[\]-~]*)";', ops)
        if text and actual:
            return "message", f".message {quote(text[1])}", f".string {quote(actual[1])}"
    if not ty:
        return
    if len(graph) == 1:
        value = ty.lstrip("&")
        place = r"\(\*_2\)" if ty.startswith("&") else "_2"
        ops = " ".join(line for line in graph[0] if not line.startswith("// DBG: "))
        if ty.startswith("&&"):
            if not ops.startswith("_3 = no_retag copy (*_2); "):
                return
            place, ops = r"\(\*_3\)", ops.partition("; ")[2]
        hit = re.fullmatch(r"_0 = ((?:no_retag )?copy |move |&)\(" + place + r"\.(\d+): .+\); return;", ops)
        if hit:
            pos = None
            borrow = hit[1] == "&"
            if value.startswith("(") and re.fullmatch(r"&?\(\w+(?:, *\w+)+\)", arg):
                by_ref = ty.startswith("&") and not arg.startswith("&")
                for i, name in enumerate(re.split(", *", arg.removeprefix("&")[1:-1])):
                    if name != "_" and ((borrow == by_ref and whole(name)) or
                                       (by_ref and not borrow and whole("*"+name))):
                        pos = i
            elif re.fullmatch(r"\w+",arg):
                field = re.match(("&" if borrow else "") + arg + r"\.(\w+)\s*[,)]", expr)
                if field and field[1].isdigit():
                    pos = int(field[1])
                elif field:
                    decl = lookup(table, value.split("<")[0])
                    if len(decl)==1 and len(decl[0])==1:
                        labels = decl[0][0].split()[1:]
                        if field[1] in labels:
                            pos = labels.index(field[1])
            if pos is not None:
                return "project", f".field {pos}", f".project {hit[2]}"
    if not re.fullmatch(r"\w+", arg):
        return
    if result == ty == "usize" and whole(arg + " + 1") and len(graph)==1:
        add = re.fullmatch(r"_0 = Add\(copy _2, const (\d+)_usize\); return;", " ".join(graph[0]))
        if add:
            return "increment", ".next", f".add {add[1]}"
    if ty == "&u8" and result == "u8" and whole(arg + ".to_ascii_lowercase()"):
        if graph == [["_0 = core::num::<impl u8>::to_ascii_lowercase(move _2) -> [return: bb1, unwind unreachable];"],
                     ["return;"]]:
            return "lower", ".lower", ".asciiLower"
    if result == "bool" and whole("!" + arg + ".is_empty()"):
        method = {"&&[u8]": "core::slice::<impl [u8]>", "&&str": "core::str::<impl str>",
                  "&Vec<u8>": "Vec::<u8>", "&String": "String",
                  "&alloc::vec::Vec<u8>": "alloc::vec::Vec::<u8>",
                  "&alloc::string::String": "alloc::string::String"}.get(ty)
        if not method:
            return
        prefix = ["_4 = no_retag copy (*_2);"] if ty.startswith("&&") else []
        op = f"_3 = {method}::is_empty(move {'_4' if prefix else '_2'}) -> [return: bb1, unwind unreachable];"
        if graph == [prefix + [op], ["_0 = Not(move _3);", "return;"]]:
            return "nonempty", ".nonempty", ".notEmpty"


def check_classes(out):
    # Keep the class definitions independent of the Rust byte methods used
    # in MIR. Emit a replayable probe for each Linux guest as well.
    src = out / "ascii.rs"
    code = ["#![forbid(unsafe_code)]", "fn main() {", "    for n in 0..=255u8 {"]
    for name, chars in fragments.classes.items():
        keys = sorted(chars.encode("ascii"))
        code.append(f'        assert_eq!(n.is_ascii_{name}(), {keys}.contains(&n), "{name} at {{n}}");')
    count = len(fragments.classes) * 256
    src.write_text("\n".join([*code, "    }", f'    println!("{count} ASCII comparisons passed");', "}", ""]))
    sp.run(["rustc", "--edition=2024", str(src), "-o", str(out/"ascii")], check=True)
    sp.run([str(out/"ascii")], check=True)


def validate(arch, deps, out, types):
    if arch == "aarch64":
        check_classes(out)
    names = out / (arch + ".types")
    with names.open("w") as file:
        sp.run([str(types), *sorted(deps.parent.joinpath("declarations").glob("*.rs"))], stdout=file, check=True)
    proof = out / (arch + "-values.lean")
    table = declarations(names)
    expected = Counter((crate, key[5:], method) for crate, items in table.items()
                       for key, rows in items.items() if key.startswith("$auto") for method, in rows)
    results, proofs, ctfe = generate(deps, table, proof)
    check_lean(proof, proofs.values())
    counts = Counter(f for f, _ in results.values())
    # Coverage can grow. A lost family cannot be offset by a gain in another.
    # cmp replaced two newline predicate closures with the verified sedes scan.
    # Guard the arguments at both sites without counting cmp as a checked body.
    grep, = deps.glob("rustbox_grep-*.mir")
    cmp, = [body for _, sig, body in bodies(grep.read_text()) if sig.startswith("fn compare::cmp(")]
    if re.findall(r"= count_byte\(([^,]+),", cmp) != ["const 10_u8"] * 2:
        raise ValueError("expected two cmp newline counts")
    # cut combines two scalar decoding loops. Guard the remaining length
    # projection separately from the newly covered libc stat projections.
    if not any(f == "project" and "applets/primitives/src/cut.rs:" in sig
               and "_2: (char, usize)) -> usize" in sig
               for (_, _, sig), (f, _) in results.items()):
        raise ValueError("missing cut scalar length projection")
    # DecodeTable no longer stores max_len or emits its test-only accessor.
    # bzip_bits.validate checks the replacement table layout and both lookups.
    # Shared account scans replace four delimiter callbacks. parse_u32_ascii
    # checks digits inline. Both Key constructors and group projections remain required.
    # The private BitMasks pair and its SVE projection are gone.
    # classify_reg subsumes fp_immidx_code. emit_atomic uses the raw opcode without an AtomicOp clone.
    # Staged cp no longer projects st_mode from a second special-file stat.
    floor = Counter(ctor=1112, clone=391, marker=266, payload_hash=3,
                    tags=154, record_eq=87, record_debug=199, unit_debug=12,
                    enum_debug=74, byte=371, digit=46, record_clone=76, record_default=88,
                    record_hash=8, tag_hash=21, message=270, nonempty=65, project=169,
                    increment=25, payload_clone=49, payload_fmt=57, partial_order=17,
                    unit_clone=13, unit_default=13, variant_default=5, accessor=58, setter=18,
                    format=104, owned_message=65, to_string=37, errno=46, discard=34,
                    parse_ok=47, length=4, checked_add=12, clone_capture=36, slice_copy=17,
                    flag=33, literal_set=19, membership=19, ascii_set=33, threshold=55, captured=99, file_kind=16,
                    success=16, variant=18, identity=7, delegate=192, literal_copy=11, bytes_equal=30, strip=26, cast=13, checked_cast=9)
    if floor - counts:
        raise ValueError(("value proof coverage decreased", floor - counts))
    print(arch, len(proofs) - len(controls_required), "value certificates and", len(controls_required),
          "witnesses for", len(results), "MIR bodies", counts)
    return results, ctfe, expected


def perturb(result, sig, body, table, text, paired):
    """Change MIR, translate it again and require observable disagreement."""
    kind, spec, _ = result
    args = "[]"
    if kind == "cast" and spec == ".lowBits 16":
        edited = body.replace("as u16 (IntToInt)", "as u8 (IntToInt)")
    elif kind == "strip" and spec == ".trim false [48, 88]":
        edited = body.replace('"0X"', '"0Y"')
    elif kind == "bytes_equal" and spec == ".bytesEqual true [46, 46]":
        edited = body.replace("::eq(", "::ne(")
    elif kind == "literal_copy" and spec == ".bytesLiteral [47]":
        edited = body.replace('b"/"', 'b"-"')
    elif kind == "delegate" and "fn run_chown(" in sig:
        edited = body.replace("const true,", "const false,")
    elif kind == "file_kind" and spec == ".fileKind true 4":
        edited = body.replace("const 16384_u32", "const 0_u32")
    elif kind == "captured" and spec == ".related .gt true":
        edited = body.replace("Gt(move _3, copy _2)", "Gt(copy _2, move _3)")
    elif kind == "threshold" and spec == ".threshold .gt 0":
        edited = body.replace("Gt(", "Ge(")
    elif kind == "membership" and spec == ".byteSet true [0, 10, 13]":
        edited = body.replace("0: bb2,", "1: bb2,")
    elif kind == "project" and spec == ".field 1" and "_0 = &((*_2).1:" in body:
        edited = body.replace("_0 = &((*_2).1:", "_0 = &((*_2).0:")
    elif kind == "variant" and "BadHuffmanWeights" in spec:
        edited = body.replace("BadHuffmanWeights", "BadHuffmanStream")
    elif kind == "success" and spec == ".succeed (some 0)":
        edited = body.replace("const 0_usize", "const 1_usize")
    elif kind == "flag" and spec == ".hasFlag false":
        edited = body.replace("Not(move _3)", "move _3")
    elif kind == "literal_set" and 'b"nNoO"' in body:
        edited = body.replace('b"nNoO"', r'b"\x00NoO"')
    elif kind == "format" and spec == '.display "tar: " ""':
        edited = body.replace("tar: ", "bad: ")
    elif kind == "errno" and spec == ".errno 22":
        edited = body.replace("const 22_i32", "const 5_i32")
    elif kind == "setter" and "::read(" in sig and spec == ".update 0 true":
        edited = body.replace("((*_1).0: bool)", "((*_1).1: bool)")
    elif kind == "accessor" and "::getuid(" in sig:
        labels = lookup(table, "Sys")[0][0].split()[1:]
        edited = body.replace(f"((*_1).{labels.index('real_uid')}:", f"((*_1).{labels.index('uid')}:")
    elif kind == "partial_order":
        edited = body.replace("cmp(move _1, move _2)", "cmp(move _2, move _1)")
    elif kind == "variant_default" and spec == '.assemble "Ready" []':
        edited = body.replace("const Gate::Ready;", "const Gate::Blocked;")
    elif kind == "ctor" and spec.endswith(" 2"):
        edited = body.replace("(move _1, move _2);", "(move _2, move _1);")
        args = "[1,2]"
    elif kind == "payload_clone" and spec.startswith('[(0,.assemble "Rsa" ["n", "e"]'):
        edited = body.replace("as Rsa).1:", "as Rsa).0:")
    elif kind == "payload_fmt" and spec.startswith("[(0,.unitName "):
        edited = re.sub(r'write_str\(move _2, const "\w+"', 'write_str(move _2, const "Wrong"', body)
    elif kind == "increment":
        edited = body.replace("1_usize", "2_usize")
    elif kind == "message":
        edited = re.sub(r'_0 = const "[^"]+";', '_0 = const "wrong";', body)
    elif kind == "record_clone":
        edited = body.replace("((*_1).1:", "((*_1).0:")
    elif kind == "record_default" and spec.endswith('["consumed", "written"]'):
        edited = body.replace("consumed: move _1, written: move _2", "consumed: move _2, written: move _1")
    elif kind == "record_hash" and spec == ".recordHash 2":
        edited = body.replace("((*_1).1:", "((*_1).0:")
    elif kind == "byte":
        edited = body.replace("Eq(copy _3,", "Ne(copy _3,")
    elif kind == "tags":
        edited = body.replace("discriminant((*_2))", "discriminant((*_1))")
    elif kind == "record_debug":
        edited = body.replace("((*_1).1:", "((*_1).0:")
    elif kind == "enum_debug" and spec.startswith(".variants [(0,"):
        edited = re.sub(r'_3 = const "\w+";', '_3 = const "Wrong";', body)
    else:
        return
    if edited == body:
        return
    family, expected, bad = read(sig, instructions(edited), table, text, paired)
    if family != kind or spec != expected:
        raise ValueError("mutation changed contract")
    return spec, bad, args


def record_equal(n, graph):
    """Follow successful field comparisons and require every miss to return false."""
    if not n:
        if graph == [["_0 = const true;", "return;"]]:
            return "record_eq", ".recordEq 0", ".chain []"
        return
    seen, order = set(), []

    def terminal(tail, want_false, path=frozenset()):
        if want_false and tail and tail[0] == "_0 = const false;":
            return terminal(tail[1:], False, path)
        if len(tail) == 1 and (jump := re.fullmatch(r"goto -> bb(\d+);", tail[0])):
            block = int(jump[1])
            if block in path:
                return False
            seen.add(block)
            return terminal(graph[block], want_false, path | {block})
        return not want_false and tail == ["return;"]

    index = 0
    while index not in seen:
        seen.add(index)
        row = graph[index]
        if len(row) < 3:
            return
        a = re.fullmatch(r"(_\d+) = (copy |&)\(\(\*_1\)\.(\d+): (.+)\);", row[0])
        b = re.fullmatch(r"(_\d+) = (copy |&)\(\(\*_2\)\.(\d+): (.+)\);", row[1])
        if not a or not b or a[1] == b[1] or a.groups()[1:] != b.groups()[1:]:
            return
        order.append(int(a[3]))
        if a[2] == "copy ":
            op = re.fullmatch(r"(_\d+) = Eq\(move (_\d+), move (_\d+)\);", row[2])
            tail = row[3:]
        else:
            op = re.fullmatch(r"(_\d+) = <.+ as (?:core::cmp::)?PartialEq>::eq\(move (_\d+), move (_\d+)\) -> "
                              r"\[return: bb(\d+), unwind unreachable\];", row[2])
            if not op or len(row) != 3 or int(op[4]) in seen:
                return
            seen.add(int(op[4]))
            tail = graph[int(op[4])]
        if not op or (op[2],op[3]) != (a[1],b[1]):
            return
        if op[1] == "_0":
            if terminal(tail, False) and len(seen) == len(graph):
                return "record_eq", f".recordEq {n}", f".chain {order}"
            return
        step = re.fullmatch(r"switchInt\(move (_\d+)\) -> \[0: bb(\d+), otherwise: bb(\d+)\];", " ".join(tail))
        if not step or step[1] != op[1] or not terminal(["goto -> bb" + step[2] + ";"], True):
            return
        index = int(step[3])


def check_lean(proof, proofs):
    result = sp.run(["lean", "-j3", "-M2300", str(proof)], capture_output=True, text=True, timeout=180)
    log = proof.with_suffix(".log")
    log.write_text(result.stdout + result.stderr)
    if result.returncode or result.stderr or "warning:" in result.stdout:
        raise ValueError(log)
    uses = re.findall(r"'Checked\.(\w+)' (?:depends on axioms: \[([^\]]*)\]|does not depend on any axioms)", result.stdout)
    if [name for name, _ in uses] != list(proofs) or any(
            set(ax.split(", ")) - {"", "propext", "Quot.sound", "Classical.choice"} for _, ax in uses):
        raise ValueError(("incomplete or untrusted proof", log))
