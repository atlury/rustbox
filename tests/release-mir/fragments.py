"""Small closure contracts. Accept complete, straight-line, returning MIR only."""
import ast
import json
import re

# Linux UAPI values shared by the two release targets.
errno = dict(EPERM=1, ENOENT=2, EINTR=4, EIO=5, EBADF=9, EAGAIN=11, ENOMEM=12,
             EACCES=13, EEXIST=17, ENOTDIR=20, EISDIR=21, EINVAL=22, EPIPE=32,
             ENAMETOOLONG=36, ENOSYS=38, ELOOP=40, EOVERFLOW=75, ENOTSUP=95)


def straight(graph):
    """Remove only the fall-through edges and a final argument cleanup."""
    if graph[-1][-1:] != ["return;"]:
        return
    ops = []
    for i, block in enumerate(graph[:-1]):
        edge = f" -> [return: bb{i+1}, unwind unreachable];"
        if not block or not block[-1].endswith(edge):
            return
        ops.extend(block[:-1])
        ops.append(block[-1][:-len(edge)] + ";")
    ops.extend(graph[-1][:-1])
    if ops[-1:] == ["drop(_2);"]:
        ops.pop()
    return " ".join(ops)


def display(arg, expr, ty, ops, captures):
    # One Display argument, a short literal on either side, no format flags.
    # Compare the source template with the byte-coded fmt::Arguments payload.
    fmt = re.match(r'(?:alloc::)?format!\("([^"{}\\]*)\{(\w+)\}([^"{}\\]*)"\)\s*[,)]', expr)
    if not fmt or not (arg == fmt[2] or not arg and fmt[2] in captures):
        return
    if arg:
        first = rf"_5 = &_2; _7 = core::fmt::rt::Argument::<'_>::new_display::<{re.escape(ty)}>\(move _5\); "
        value, args, items, slot, buf = 3, 4, 6, 7, 8
    else:
        first = (r"_7 = no_retag copy \(_1\.0: &[^;]+\); "
                 r"_5 = core::fmt::rt::Argument::<'_>::new_display::<[^;]+>\(move _7\); ")
        value, args, items, slot, buf = 2, 3, 4, 5, 6
    match = re.fullmatch(first +
        rf"_{items} = \[move _{slot}\]; _{buf} = &_{items}; "
        rf"_{args} = (?:core::fmt::)?Arguments::<'_>::new::<(\d+), 1>\(const "
        rf'(b"(?:[^"\\]|\\.)*"), move _{buf}\); '
        rf"_{value} = (?:alloc::fmt::)?format\(move _{args}\); "
        rf"_0 = (?:core::hint::)?must_use::<(?:alloc::string::)?String>\(move _{value}\);", ops)
    if not match:
        return
    raw = ast.literal_eval(match[2])
    if len(raw) != int(match[1]):
        return
    # The runtime formatter uses 0xc0 for the next plain placeholder and
    # a zero byte for end of template. A length consumes exactly that many bytes.
    parts = re.fullmatch(rb'([\x01-\x7f].*?)?\xc0([\x01-\x7f].*)?\x00', raw, re.S)
    if not parts:
        return
    literals = []
    for part in parts.groups():
        if part and (len(part) != part[0] + 1 or not part[1:].isascii()):
            return
        literals.append(part[1:].decode() if part else "")
    return ("format", ".display " + json.dumps(fmt[1]) + " " + json.dumps(fmt[3]),
            ".formatArg " + " ".join(map(json.dumps, literals)))


def read(arg, expr, ty, result, graph, text):
    ops = straight(graph)
    if ops is None:
        return

    def whole(code):
        return re.match(re.escape(code) + r"\s*[,)]", expr)

    captures = re.findall(r"^    debug (\w+) => \(\*\(_1\.0: &[^;]+\)\);$", text.split("    bb0:",1)[0], re.M)
    if arg in ("", "_", "()"):
        if result == "()" and whole("()") and not ops:
            return "discard", ".discard", ".retUnit"
        if result == "i32":
            lit = re.match(r"(libc::\w+|[0-9]+)\s*[,)]", expr)
            mir = re.fullmatch(r"_0 = const (\d+)_i32;", ops)
            if lit and mir:
                code = int(lit[1]) if lit[1].isdigit() else errno.get(lit[1][6:])
                if code is not None:
                    return "errno", f".errno {code}", f".constant {mir[1]}"
        if result in ("String", "alloc::string::String"):
            code = re.match(r'"([ -!#-\[\]-~]*)"\.into\(\)\s*[,)]', expr)
            lit = re.fullmatch(r'_0 = <&str as (?:core::convert::)?Into<(?:alloc::string::)?String>>::into\(const "([ -!#-\[\]-~]*)"\);', ops)
            if code and lit:
                return "owned_message", ".message "+json.dumps(code[1]), ".string "+json.dumps(lit[1])
        if (result == "Vec<Vec<u8>>" and len(captures) == 1 and whole(captures[0] + ".clone()") and
            re.fullmatch(r"(_\d+) = no_retag copy \(_1\.0: &alloc::vec::Vec<alloc::vec::Vec<u8>>\); "
                         r"_0 = <Vec<Vec<u8>> as Clone>::clone\(move \1\);", ops)):
            return "clone_capture", ".clone", ".copySelf"
    if result in ("String", "alloc::string::String"):
        if not arg or (ty and re.fullmatch(r"\w+", arg)):
            fmt = display(arg, expr, ty, ops, captures)
            if fmt:
                return fmt
        if ty and whole(arg + ".to_string()") and re.fullmatch(
                r"_3 = &_2; _0 = <"+re.escape(ty)+r" as (?:alloc::string::)?ToString>::to_string\(move _3\);", ops):
            return "to_string", '.display "" ""', '.formatArg "" ""'
    if not ty or not re.fullmatch(r"\w+", arg):
        return
    if ty == "&[u8]" and result in ("Vec<u8>", "alloc::vec::Vec<u8>") and whole(arg + ".to_vec()"):
        if ops == "_0 = alloc::slice::<impl [u8]>::to_vec(move _2);":
            return "slice_copy", ".copySlice", ".toVec"
    if result == "usize" and whole(arg+".len()"):
        owner = {"&Vec<u8>":"Vec::<u8>", "&[u8]":"core::slice::<impl [u8]>",
                 "&alloc::vec::Vec<u8>":"alloc::vec::Vec::<u8>",
                 "&str":"core::str::<impl str>", "&String":"String"}.get(ty)
        if owner and ops == f"_0 = {owner}::len(move _2);":
            return "length", ".count", ".len"
    if opt := re.fullmatch(r"(?:core::option::)?Option<([ui](?:8|16|32|64|128|size))>", result):
        n = opt[1]
        if ty == "&str" and (whole(arg+".parse().ok()") or whole(f"{arg}.parse::<{n}>().ok()")):
            if re.fullmatch(rf"_3 = core::str::<impl str>::parse::<{n}>\(move _2\); "
                            rf"_0 = (?:core::result::)?Result::<{n}, (?:core::num::)?ParseIntError>::ok\(move _3\);", ops):
                return "parse_ok", ".parseInt", ".ok"
        if ty == n and n.startswith("u") and len(captures) == 1 and whole(f"{arg}.checked_add({captures[0]})"):
            if ops == (f"_4 = no_retag copy (_1.0: &{n}); _3 = copy (*_4); "
                       f"_0 = core::num::<impl {n}>::checked_add(move _2, move _3);"):
                bound = 1 << (64 if n == "usize" else int(n[1:]))
                return "checked_add", f".checkedSum {bound}", f".checkedAdd {bound}"


byte_literal = r"""(?:b'(?:[^'\\]|\\[nrt0\\'"]|\\x[0-9a-fA-F]{2})'|\d+)"""


def literal(text):
    return ast.literal_eval(text)[0] if text.startswith("b") else int(text)


def membership(arg, expr, graph):
    # The two cases must join at a return with no additional instructions.
    if len(graph) != 4 or graph[3] != ["return;"] or len(graph[0]) != 2 or graph[0][0] != "_3 = copy (*_2);":
        return
    choices = re.match(rf"matches!\({arg}, ({byte_literal}(?: \| {byte_literal})*)\)\s*[,)]", expr)
    pair = re.match(rf"{arg} == ({byte_literal}) \|\| {arg} == ({byte_literal})\s*[,)]", expr)
    false = ["_0 = const false;", "goto -> bb3;"]
    true = ["_0 = const true;", "goto -> bb3;"]
    if choices and graph[1:3] == [false, true]:
        arms = re.fullmatch(r"switchInt\(copy _3\) -> \[((?:\d+: bb2, )+)otherwise: bb1\];", graph[0][1])
        if not arms:
            return
        want = [literal(x) for x in choices[1].split(" | ")]
        got = [int(x) for x in re.findall(r"(\d+):", arms[1])]
    elif pair and graph[1] == true:
        arm = re.fullmatch(r"switchInt\(copy _3\) -> \[(\d+): bb1, otherwise: bb2\];", graph[0][1])
        other = re.fullmatch(r"_0 = Eq\(copy _3, const (\d+)_u8\); goto -> bb3;", " ".join(graph[2]))
        if not arm or not other:
            return
        want, got = list(map(literal, pair.groups())), [int(arm[1]), int(other[1])]
    else:
        return
    if max(want + got) < 256:
        return "membership", f".byteSet true {sorted(want)}", f".switchByte true {sorted(got)}"


def predicate(binding, expr, ty, graph):
    m = re.fullmatch(r"(&{0,2})(\w+)", binding)
    if not m or not ty or not re.fullmatch(r"&{0,2}(?:i8|u(?:8|16|32|64|128|size))", ty):
        return
    refs, name = m.groups()
    depth = ty.count("&")
    if depth < len(refs):
        return
    if ty == "&u8" and refs == "&" and len(graph) == 4:
        return membership(name, expr, graph)
    if ty.endswith("u8") and len(graph) == 2:
        test = re.match(name+r"\.(is_ascii_digit|is_ascii_whitespace)\(\)\s*[,)]", expr.lstrip("!"))
        if not test or expr.startswith("!!"):
            return
        prefix, reg = [(["_3 = &_2;"],"_3"), ([], "_2"), (["_3 = no_retag copy (*_2);"],"_3")][depth]
        target = "_0"
        tail = ["return;"]
        neg = expr.startswith("!")
        if neg:
            target = "_3" if depth == 1 else "_4"
            tail.insert(0, f"_0 = Not(move {target});")
        call = f"{target} = core::num::<impl u8>::{test[1]}(move {reg}) -> [return: bb1, unwind unreachable];"
        if graph != [prefix + [call], tail]:
            return
        if test[1] == "is_ascii_digit" and not neg:
            return "digit", ".digit", ".asciiDigit"
        # Rust ASCII whitespace deliberately excludes vertical tab.
        xs = [9, 10, 12, 13, 32] if test[1] == "is_ascii_whitespace" else list(range(48, 58))
        flags = f"{str(not neg).lower()} {xs}"
        return "ascii_set", ".byteSet "+flags, ".switchByte "+flags
    if len(graph) != 1:
        return
    op = re.match(re.escape("*"*(depth-len(refs))+name) + rf" (==|!=|<=|>=|<|>) ({byte_literal})\s*[,)]",expr)
    if not op:
        return
    n = literal(op[2])
    scalar = ty.lstrip("&")
    loads = [[], ["_3 = copy (*_2);"], ["_4 = no_retag copy (*_2);", "_3 = copy (*_4);"]][depth]
    if graph[0][:-2] != loads or graph[0][-1:] != ["return;"] or len(graph[0]) != len(loads)+2:
        return
    var = "_3" if depth else "_2"
    mir = re.fullmatch(rf"_0 = (Gt|Ge|Lt|Le|Eq|Ne)\((?:move|copy) {var}, const (\d+)_{scalar}\);",graph[0][-2])
    if not mir:
        return
    rel = {"==":"eq","!=":"ne",">":"gt","<":"lt",">=":"ge","<=":"le"}[op[1]]
    # musl c_char is signed on x86_64. Testing for a NUL byte is invariant
    # under reinterpretation. Never reinterpret signed ordering as unsigned.
    if scalar == "i8":
        if n or int(mir[2]) or rel not in ("eq", "ne") or mir[1] not in ("Eq", "Ne"):
            return
    if scalar in ("i8", "u8") and rel in ("eq","ne") and mir[1] in ("Eq","Ne"):
        return "byte", f".byteTest {str(rel=='eq').lower()} {n}", f".cmpByte {str(mir[1]=='Eq').lower()} {mir[2]}"
    return "threshold", f".threshold .{rel} {n}", f".intTest .{mir[1].lower()} {mir[2]}"
