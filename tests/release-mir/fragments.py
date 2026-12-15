"""Small closure contracts. Accept complete, straight-line, returning MIR only."""
import ast
import json
import re
import string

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


# Restrict Rust escapes to the common subset decoded identically by Python.
quoted_text = r'"(?:[ -!#-\[\]-~]|\\(?:["\\nrt]|x[0-7][\da-fA-F]))*"'
literal_text = "b?" + quoted_text
# rustc additionally escapes apostrophes inside byte strings.
mir_text = quoted_text.replace('["', '["\'')


def octets(s):
    data = ast.literal_eval(s)
    return list(data if isinstance(data, bytes) else data.encode())


def literals(arg, expr, ty, result, ops, text):
    """Bind literal comparisons, prefix/suffix removal and explicit byte copies."""
    if arg in ("", "_") and result in ("Vec<u8>", "alloc::vec::Vec<u8>"):
        copy = re.match(rf'(b{quoted_text})\.to_vec\(\)\s*[,)]', expr)
        slot = "_3" if ty else "_2"
        code = re.fullmatch(rf'{slot} = const (b{mir_text}) as &\[u8\] \(PointerCoercion\(Unsize, Implicit\)\); '
                            rf'_0 = alloc::slice::<impl \[u8\]>::to_vec\(move {slot}\);', ops)
        if copy and code:
            return "literal_copy", f".bytesLiteral {octets(copy[1])}", f".bytesCopy {octets(code[1])}"
    strip = re.match(rf'(\w+)\.strip_(prefix|suffix)\(({literal_text})\)\s*[,)]', expr)
    if strip:
        typ = "&[u8]" if strip[3].startswith("b") else "&str"
        if result not in (f"Option<{typ}>", f"core::option::Option<{typ}>"):
            return
        if arg == "" and not ty:
            capture = f"(_1.0: {typ})"
            if f"    debug {strip[1]} => (*{capture});\n" not in text.split("    bb0:")[0]:
                return
            start = f"_2 = no_retag copy {capture}; "
        elif arg == strip[1] and ty == typ:
            start = ""
        else:
            return
        method = r'slice::<impl \[u8\]>' if typ == "&[u8]" else 'str::<impl str>'
        call = re.fullmatch(re.escape(start) + rf'_0 = (?:core::)?{method}::strip_(prefix|suffix)::<'
                            rf'(&str|\[u8; \d+\])>\(move _2, const ({literal_text})\);', ops)
        if call:
            actual = octets(call[3])
            if call[2] == (f"[u8; {len(actual)}]" if typ == "&[u8]" else "&str"):
                return ("strip", f".trim {str(strip[2]=='suffix').lower()} {octets(strip[3])}",
                        f".strip {str(call[1]=='suffix').lower()} {actual}")
    if result != "bool" or not ty or not re.fullmatch(r"\w+", arg):
        return
    test = re.match(rf'(\*?){arg} (==|!=) ({literal_text})\s*[,)]', expr)
    if not test:
        return
    src = ty[1:] if test[1] and ty.startswith("&&") else ty
    if src not in ("&[u8]", "&str", "&alloc::vec::Vec<u8>", "&Vec<u8>"):
        return
    lhs = "move _2" if test[1] else "move _3"
    pre = "" if test[1] else "_3 = &_2; "
    call = re.fullmatch(re.escape(pre + "_0 = <" + src) + r" as (?:core::cmp::)?PartialEq(?:<&\[u8; (\d+)\]>)?>::"
                        rf"(eq|ne)\({lhs}, const ([^;]+::promoted\[0\])\);", ops)
    if not call:
        return
    # Resolve the exact promoted reference within this closure's own section.
    rhs = f"&[u8; {call[1]}]" if call[1] else "&str"
    names = re.findall(r"^const ([^\n]+::promoted\[0\]): ", text, re.M)
    if len(names) != 1 or not ("::" + call[3]).endswith("::" + names[0]):
        return
    short = names[0]
    block = re.findall(rf"^const {re.escape(short)}: &{re.escape(rhs)} = \{{\n"
                       rf"    let mut _0: &{re.escape(rhs)};\n    let mut _1: {re.escape(rhs)};\n\n"
                       rf"    bb0: \{{\n        _1 = const ({literal_text});\n        _0 = &_1;\n"
                       r"        return;\n    \}\n\}$", text, re.M)
    if len(block) == 1 and (not call[1] or len(octets(block[0])) == int(call[1])):
        return ("bytes_equal", f".bytesEqual {str(test[2]=='==').lower()} {octets(test[3])}",
                f".bytesCmp {str(call[2]=='eq').lower()} {octets(block[0])}")


width = {"u8": 8, "u16": 16, "u32": 32, "u64": 64, "usize": 64, "u128": 128}


def conversion(arg, expr, ty, result, ops):
    """Unsigned sources and Unicode scalar values, with 64-bit usize."""
    if not ty or not re.fullmatch(r"&?\w+", arg) or ty.lstrip("&") not in (*width, "char"):
        return
    if result in width and ty.startswith("&") == arg.startswith("&"):
        cast = re.match(re.escape(arg.lstrip("&")) + r" as (\w+)\s*[,)]", expr)
        load, reg = (r"_3 = copy \(\*_2\); ", "_3") if ty.startswith("&") else ("", "_2")
        op = re.fullmatch(load + rf"_0 = copy {reg} as (\w+) \(IntToInt\);", ops)
        if cast and op and cast[1] in width and op[1] in width:
            return "cast", f".lowBits {width[cast[1]]}", f".truncate {width[op[1]]}"
    opt = re.fullmatch(r"(?:core::option::)?Option<([ui](?:8|16|32|64|128|size))>", result)
    if not opt or ty not in width:
        return
    to = opt[1]
    if re.match(rf"{to}::try_from\({arg}\)\.ok\(\)\s*[,)]", expr):
        method = rf"<{to} as (?:core::convert::)?TryFrom<{ty}>>::try_from"
    elif re.match(rf"{arg}\.try_into\(\)\.ok\(\)\s*[,)]", expr):
        method = rf"<{ty} as (?:core::convert::)?TryInto<{to}>>::try_into"
    else:
        return
    if re.fullmatch(rf"_3 = {method}\(move _2\); _0 = (?:core::result::)?Result::<{to}, "
                    r"(?:core::num::TryFromIntError|TryFromIntError|Infallible|core::convert::Infallible)>::ok\(move _3\);", ops):
        bits = width["u" + to[1:]] - int(to.startswith("i"))
        return "checked_cast", f".representable {bits}", f".tryCast {bits}"


def contains(arg, expr, ty, ops, text):
    """Literal byte sets or the precise flags field captured by a closure."""
    if ty not in ("u8", "&u8", "&&u8") or not re.fullmatch(r"&?\w+", arg):
        return
    call = "core::slice::<impl [u8]>::contains"
    name = arg.lstrip("&")
    if ty != "u8" and not arg.startswith("&"):
        src = re.match(rf'(b{quoted_text})\.contains\({name}\)\s*[,)]', expr)
        if not src:
            return
        literal = re.match(rf'_3 = const (b{mir_text}) as &\[u8\] \(PointerCoercion\(Unsize, Implicit\)\); ',
                           ops)
        load, reg = ("", "_2") if ty == "&u8" else ("_4 = no_retag copy (*_2); ", "_4")
        if literal and literal.string[literal.end():] == f"{load}_0 = {call}(move _3, move {reg});":
            return "literal_set", f".byteSet true {octets(src[1])}", f".switchByte true {octets(literal[1])}"
        return
    src = re.match(rf'(!?)(\w+)\.flags\.contains\(&{name}\)\s*[;,)]', expr)
    if not src or ty != "u8" or name != arg:
        return
    field = re.findall(rf"^    debug {src[2]}__flags => \(\*\(\(\*_1\)\.0: &(alloc::vec::Vec<u8>|\[u8\])\)\);$",
                       text.split("    bb0:", 1)[0], re.M)
    if len(field) != 1:
        return
    for temp in (False, True):
        data, key = 3+temp, 4+temp
        if field[0] == "[u8]":
            data, key = key, data
            setup = f"_{data} = no_retag copy ((*_1).0: &[u8]); "
        else:
            setup = (f"_{key+1} = no_retag copy ((*_1).0: &{field[0]}); "
                     f"_{data} = <{field[0]} as Deref>::deref(move _{key+1}); ")
        result = "_3" if temp else "_0"
        head = setup + f"_{key} = &_2; {result} = {call}(move _{data}, move _{key});"
        tails = {" _0 = Not(move _3);": False, " _0 = move _3;": True} if temp else {"": True}
        if ops.startswith(head) and ops[len(head):] in tails:
            flag = str(tails[ops[len(head):]]).lower()
            return "flag", ".hasFlag " + str(not src[1]).lower(), ".containsByte " + flag


def read(arg, expr, ty, result, graph, text):
    ops = straight(graph)
    if ops is None:
        return

    if result == "bool" and "::contains(" in ops and (part := contains(arg, expr, ty, ops, text)):
        return part
    if special := literals(arg, expr, ty, result, ops, text) or conversion(arg, expr, ty, result, ops):
        return special

    def whole(code):
        return re.match(re.escape(code) + r"\s*[,)]", expr)

    captures = re.findall(r"^    debug (\w+) => \(\*\(_1\.0: &[^;]+\)\);$", text.split("    bb0:",1)[0], re.M)
    if arg in ("", "_", "()"):
        if result == "()" and whole("()") and not ops:
            return "discard", ".discard", ".retUnit"
        variant = re.match(r"(\w+::[A-Z]\w*)\s*[,)]", expr)
        ctor = re.fullmatch(r"_0 = (\w+::[A-Z]\w*);", ops)
        if variant and ctor and variant[1].startswith(result+"::"):
            return "variant", f'.assemble "{variant[1]}" []', f'.construct "{ctor[1]}" []'
        ok = re.match(r"Ok\((\(\)|\d+)\)\s*[,)]", expr)
        ret = re.fullmatch(r"_0 = (?:core::result::)?Result::<(\(\)|usize), (?:alloc::string::)?String>::Ok\(const (\(\)|\d+_usize)\);", ops)
        if ok and ret:
            def count(s):
                return "none" if s == "()" else f"(some {int(s.removesuffix('_usize'))})"
            return "success", ".succeed "+count(ok[1]), ".retOk "+count(ret[2])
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
    if arg != "_" and ((whole(arg) and result == ty and ops == "_0 = copy _2;") or
                       (whole("*"+arg) and ty == "&"+result and ops == "_0 = copy (*_2);")):
        return "identity", ".clone", ".copySelf"
    if ty in ("&[u8]", "&&[u8]") and result in ("Vec<u8>", "alloc::vec::Vec<u8>") and whole(arg + ".to_vec()"):
        prefix, slot = ("", "_2") if ty == "&[u8]" else ("_3 = no_retag copy (*_2); ", "_3")
        if ops == f"{prefix}_0 = alloc::slice::<impl [u8]>::to_vec(move {slot});":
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


# Byte classes are independent of the guest locale.
classes = dict(digit=string.digits, hexdigit=string.hexdigits, whitespace=string.whitespace.replace("\v", ""),
               alphabetic=string.ascii_letters, alphanumeric=string.ascii_letters + string.digits,
               uppercase=string.ascii_uppercase, lowercase=string.ascii_lowercase,
               punctuation=string.punctuation, graphic=string.digits + string.ascii_letters + string.punctuation)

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
        test = re.match(name+r"\.is_ascii_(\w+)\(\)\s*[,)]", expr.lstrip("!"))
        if not test or test[1] not in classes or expr.startswith("!!"):
            return
        prefix, reg = [(["_3 = &_2;"],"_3"), ([], "_2"), (["_3 = no_retag copy (*_2);"],"_3")][depth]
        target = "_0"
        tail = ["return;"]
        neg = expr.startswith("!")
        if neg:
            target = "_3" if depth == 1 else "_4"
            tail.insert(0, f"_0 = Not(move {target});")
        if depth == 1 and refs:
            target = "_4" if neg else "_0"
            reg = "_5" if neg else "_4"
            prefix = ["_3 = copy (*_2);", f"{reg} = &_3;"]
            if neg:
                tail[0] = "_0 = Not(move _4);"
        call = f"{target} = core::num::<impl u8>::is_ascii_{test[1]}(move {reg}) -> [return: bb1, unwind unreachable];"
        if graph != [prefix + [call], tail]:
            return
        if test[1] == "digit" and not neg:
            return "digit", ".digit", ".asciiDigit"
        # Rust ASCII whitespace deliberately excludes vertical tab.
        xs = sorted(classes[test[1]].encode())
        flags = f"{str(not neg).lower()} {xs}"
        return "ascii_set", ".byteSet "+flags, ".switchByte "+flags
    if len(graph) != 1:
        return
    scalar = ty.lstrip("&")
    bound = rf"{byte_literal}|0x[\da-fA-F]+|0o[0-7]+|\d+{scalar}|\d+ << \d+|\d+(?: \* \d+)+"
    op = re.match(re.escape("*"*(depth-len(refs))+name) + rf" (==|!=|<=|>=|<|>) ({bound})\s*[,)]",expr)
    if not op:
        return
    bits = 8 if scalar == "i8" else width[scalar]
    rhs = op[2].removesuffix(scalar)
    if " << " in rhs:
        left, shift = map(int, rhs.split(" << "))
        if shift >= bits:
            return
        n = left << shift
    elif " * " in rhs:
        n = 1
        for k in rhs.split(" * "):
            n *= int(k)
    else:
        n = ast.literal_eval(rhs)[0] if rhs.startswith("b") else int(rhs, 10 if rhs.isdecimal() else 0)
    if n >= 1 << bits:
        return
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
