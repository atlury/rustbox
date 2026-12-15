"""Refine single-argument help builders to the byte expressions in their Rust source.

Quantify over the shared constants, appending helpers and gnu_help. Vec append,
UTF-8 views and successful allocation use their ordinary value semantics.
"""
import ast
import json
import re

from fragments import literal_text, mir_text
from values import bodies, check_lean, instructions, root

constants = {("rustbox_primitive_core::diag::" if s.endswith("DESCRIPTION") else "common::") + s: s
             for s in ("HELP_OPTION_DESCRIPTION", "VERSION_OPTION_DESCRIPTION", "MODE_AND_CONTEXT_HELP",
                       "UPDATE_PARAMETERS_NOTE", "BACKUP_SUFFIX_NOTE")}
append = r"(append_ancillary_info|append_usage_builtin_warning|append_exec_status)"
lean = """import Std
namespace Checked
abbrev B := List UInt8
@[irreducible] def bytes (s : String) : B := s.toUTF8.data.toList
-- Starting at the first piece avoids reducing long leading literals on Lean 4.36.
def run : List B → B
  | [] => []
  | p :: ps => ps.foldl (· ++ ·) p
private theorem from_empty (ps : List B) : run ps = ps.foldl (· ++ ·) [] := by
  cases ps <;> simp [run]
structure Helpers where
  gnu_help : B → B → B → B → B
  label : B → B
  shortLossy : B → B
  append_ancillary_info : B → B
  append_usage_builtin_warning : B → B
  append_exec_status : B → B
""" + "".join(f"  {s} : B\n" for s in constants.values())


def lit(s):
    return "(bytes " + json.dumps(s) + ")"


def spec(source):
    """Parse the entire source expression independently of locals and call order in MIR."""
    args = {"program_name": "p", "label(program_name)": "(h.label p)",
            **{s: "h." + s for s in constants.values()}}
    strings = {}

    def save(s):
        key = "@" + str(len(strings))
        strings[key] = s
        args[key] = lit(s)
        return key

    src = re.sub(r"\\\n[ \t]*", "", source)
    src = re.sub(literal_text, lambda m: save(ast.literal_eval(m[0].removeprefix("b"))), src)
    src = "".join(src.split())
    src = re.sub(r"concat!\((@\d+(?:,@\d+)*),?\)\.as_bytes\(\)",
                 lambda m: save("".join(strings[t] for t in m[1].split(","))), src)
    if src == "letshort=String::from_utf8_lossy(short_program_name(program_name));format!(@0).into_bytes()":
        parts = strings["@0"].split("{short}")
        if any("{" in s or "}" in s for s in parts):
            raise ValueError("unsupported format field")
        return " ++ (h.shortLossy p) ++ ".join(map(lit, parts))
    pieces = []
    if vec := re.match(r"letmut(out|tail)=(Vec::new\(\)|BACKUP_SUFFIX_NOTE\.to_vec\(\));", src):
        dest = vec[1]
        src = src[vec.end():]
        if vec[2].startswith("BACKUP"):
            pieces.append("h.BACKUP_SUFFIX_NOTE")
        while src:
            if m := re.match(rf"push_bytes!\({dest},([\w@,]+)\);", src):
                pieces.extend(args[t] for t in m[1].removesuffix(",").split(","))
            elif m := re.match(rf"{dest}\.extend_from_slice\(([\w@]+),?\);", src):
                pieces.append(args[m[1]])
            elif m := re.match(append + rf"\(&mut{dest},(@\d+|label\(program_name\))\);", src):
                pieces.append(f"(h.{m[1]} {args[m[2]]})")
            elif m := re.match(r"ifprogram_name==(@\d+)\{out\.extend_from_slice\((@\d+)\);\}", src):
                pieces.append(f"(if p = {args[m[1]]} then {args[m[2]]} else [])")
            else:
                break
            src = src[m.end():]
        value = " ++ ".join(pieces)
        if dest == "out" and src in ("out", "let_=program_name;out"):
            return value
        if dest != "tail":
            raise ValueError(src)
        args["&tail"] = "(" + value + ")"
    if m := re.fullmatch(r"(?:crate::common::)?gnu_help\(program_name,(@\d+),([\w@&]+),(@\d+),?\)", src):
        return "h.gnu_help p " + " ".join(args[k] for k in m.groups())
    raise ValueError(src)


def fold(parts):
    return "(run [" + ", ".join(parts) + "])"


def getopt(lines):
    """The formatter's default display field, then two explicit references to slot zero."""
    if len(lines) != 11:
        raise ValueError("getopt instruction count")
    m = re.fullmatch(r"""_6 = Arguments::<'_>::new::<(\d+), 1>\(const (b"(?:[^"\\]|\\(?:["\\nrt]|x[\da-f]{2}))*"), move _10\);""", lines[6])
    if not m or lines != [
        "_3 = short_program_name(move _1);", "_2 = alloc::string::String::from_utf8_lossy(move _3);",
        "_7 = &_2;", "_9 = core::fmt::rt::Argument::<'_>::new_display::<Cow<'_, str>>(move _7);",
        "_8 = [move _9];", "_10 = &_8;", lines[6], "_5 = alloc::fmt::format(move _6);",
        "_4 = must_use::<alloc::string::String>(move _5);", "_0 = alloc::string::String::into_bytes(move _4);",
        "drop(_2);"
    ]:
        raise ValueError("unsupported getopt format call")
    data = ast.literal_eval(m[2])
    if len(data) != int(m[1]):
        raise ValueError("format length")
    parts = []
    for tag in (b"\xc0", b"\xc8\0\0", b"\xc8\0\0", b"\0"):
        if not data:
            raise ValueError("truncated format")
        if data[0] == 128:
            size, data = int.from_bytes(data[1:3], "little"), data[3:]
        elif 0 < data[0] < 128:
            size, data = data[0], data[1:]
        else:
            raise ValueError("invalid format length byte")
        if not data[size:].startswith(tag):
            raise ValueError("unexpected format opcode")
        parts.append(lit(data[:size].decode("ascii")))
        if tag != b"\0":
            parts.append("(h.shortLossy p)")
        data = data[size+len(tag):]
    if data:
        raise ValueError("trailing format bytes")
    return fold(parts)


def decode(name, body, text):
    g = instructions(body)
    if not g or g[-1] not in (["return;"], ["_0 = move _2;", "return;"]):
        raise ValueError("unexpected return block")
    guard = name == "base_codec::help_text"
    if guard:
        # Only the true edge appends, both edges join before the final label.
        promoted = re.findall(r"^const base_codec::help_text::promoted\[0\]: &&\[u8; 6\] = \{\n(.*?)^}", text, re.M | re.S)
        if len(promoted) != 1 or instructions(promoted[0]) != [['_1 = const b"basenc";', '_0 = &_1;', 'return;']]:
            raise ValueError("base codec promotion")
        cond = ("_29 = <&[u8] as PartialEq<&[u8; 6]>>::eq(move _30, "
                "const ports::base_codec::help_text::promoted[0]) -> [return: bb15, unwind unreachable];")
        if (len(g) != 22 or g[14] != ["_30 = &_1;", cond]
                or g[15] != ["switchInt(move _29) -> [0: bb18, otherwise: bb16];"]
                or g[17:19] != [["goto -> bb19;"]] * 2):
            raise ValueError("base codec edges")
        if (len(g[16]) != 3 or g[16][0] != "_32 = &mut _2;" or not g[16][1].startswith("_33 = const b")
                or g[16][2] != "_31 = alloc::vec::Vec::<u8>::extend_from_slice(move _32, move _33)"
                                " -> [return: bb17, unwind unreachable];"):
            raise ValueError("base codec append")
    lines = []
    for i, block in enumerate(g[:-1]):
        if guard and i in (14, 15, 17, 18):
            continue
        edge = f" -> [return: bb{i+1}, unwind unreachable];"
        if not block or not block[-1].endswith(edge):
            raise ValueError(("bad call edge", name, i))
        # Non-terminators may only form borrows, unsize literals or pack
        # the getopt display argument. Every call needs its own checked edge.
        for line in block[:-1]:
            if not re.match(r"_\d+ = (?:&|const b|\[move )", line):
                raise ValueError(("unaccounted instruction", name, i))
        lines.extend(block[:-1] + [block[-1][:-len(edge)] + ";"])
    lines.extend(g[-1][:-1])
    if name == "ul_getopt::help_text":
        return getopt(lines)

    # The generated code is single-assignment. Consume each moved local once.
    slots, used, pieces, result = {"_1": "p"}, {"_1"}, None, None

    def read(s):
        if s.startswith("move "):
            return slots.pop(s[5:])
        if s == "copy _1":
            return slots["_1"]
        if s.startswith("const "):
            if re.fullmatch("b?" + mir_text, s[6:]):
                return lit(ast.literal_eval(s[6:].removeprefix("b")))
            return "h." + constants[s[6:]]
        raise ValueError(s)

    for line in lines:
        if line == "drop(_2);" and result and pieces is not None:
            pieces = None
            continue
        a = re.fullmatch(r"(_\d+) = (.+);", line)
        if not a or a[1] in used or result:
            raise ValueError((name, line[:100]))
        k, expr = a.groups()
        used.add(k)
        if k == "_2" and expr == "alloc::vec::Vec::<u8>::new()":
            pieces = []
        elif k == "_2" and expr == "alloc::slice::<impl [u8]>::to_vec(const common::BACKUP_SUFFIX_NOTE)":
            pieces = ["h.BACKUP_SUFFIX_NOTE"]
        elif expr in ("&mut _2", "&_2") and pieces is not None:
            slots[k] = expr
        elif m := re.fullmatch(r"core::str::<impl str>::as_bytes\((const " + mir_text + r")\)", expr):
            slots[k] = read(m[1])
        elif m := re.fullmatch(r"(const b" + mir_text + r") as &\[u8\] \(PointerCoercion\(Unsize, Implicit\)\)", expr):
            slots[k] = read(m[1])
        elif m := re.fullmatch(r"<alloc::vec::Vec<u8> as Deref>::deref\((move _\d+)\)", expr):
            if read(m[1]) != "&_2":
                raise ValueError("unexpected tail borrow")
            slots[k] = fold(pieces)
        elif expr == "label(copy _1)" and guard:
            slots[k] = "(h.label " + read("copy _1") + ")"
        elif k == "_0" and (m := re.fullmatch(r"gnu_help\(move _1, (move _\d+), (move _\d+|const common::BACKUP_SUFFIX_NOTE), (const " + mir_text + r")\)", expr)):
            result = "h.gnu_help " + " ".join(map(read, ("move _1", *m.groups())))
        elif k == "_0" and expr == "move _2":
            result = fold(pieces)
            pieces = None
        else:
            m = re.fullmatch(r"(.+?)\((move _\d+), (.+)\)", expr)
            if not m or read(m[2]) != "&mut _2" or pieces is None:
                raise ValueError((name, line[:120]))
            value = read(m[3])
            if re.fullmatch(append, m[1]):
                value = f"(h.{m[1]} {value})"
            elif p := re.fullmatch(r"<alloc::vec::Vec<u8> as PushBytesExt>::push_piece::<&\[u8(?:; (\d+))?\]>", m[1]):
                if p[1] and (not m[3].startswith('const b"') or len(ast.literal_eval(m[3][6:])) != int(p[1])):
                    raise ValueError("push_piece array length")
            elif m[1] != "alloc::vec::Vec::<u8>::extend_from_slice":
                raise ValueError(m[1])
            if guard and k == "_31":
                value = f'(if p = (bytes "basenc") then {value} else [])'
            pieces.append(value)
    if result is None or pieces is not None or slots.keys() - {"_1"}:
        raise ValueError(("unfinished help builder", name))
    return result


def validate(arch, files, out):
    hits, proofs, source = {}, [], lean
    for path in files:
        if path.name.split("-")[0] != "rustbox_primitives":
            continue
        text = path.read_text()
        for pos, sig, body in bodies(text):
            m = re.fullmatch(r"fn ((?:ports::)?(\w+)::help_text|(?:arch|uname)_help_text)\(_1: &\[u8\]\) -> alloc::vec::Vec<u8> \{", sig)
            if not m:
                continue
            name, module = m.groups()
            file = "base64" if module == "base_codec" else module or "uname_arch"
            rust = (root / "applets/primitives/ports" / (file + ".rs")).read_text()
            [raw] = re.findall(r"^fn " + name.split("::")[-1] + r"\(program_name: &\[u8\]\) -> Vec<u8> \{(.*?)^}", rust, re.S | re.M)
            try:
                expected, actual = spec(raw), decode(name, body, text)
            except (KeyError, TypeError) as exc:
                raise ValueError(("unbound help operand", name)) from exc
            proof = "help_" + (module or name.split("_")[0])
            hits[path.name, text.count("\n", 0, pos)+1, sig] = "help", proof
            proofs.append(proof)
            program = "_p" if module == "test_applet" else "p"
            helpers = "" if module in ("date", "stty", "env") else "(h : Helpers)"
            source += f"theorem {proof} ({program} : B) {helpers} : {actual} = {expected} := by rfl\n"
            if module == "date":
                wrong = decode(name, body.replace('b"Usage: "', 'b"Xsage: "', 1), text)
                proofs.append("bad_usage")
                source += f"""theorem bad_usage (p : B) : {wrong} ≠ {expected} := by
  intro eq
  have k := congrArg List.head? eq
  with_unfolding_all change (some 88 : Option UInt8) = some 85 at k
  contradiction
"""
    if len(hits) != 53 or len(set(proofs)) != 54:
        raise ValueError(("incomplete help check", proofs))
    dest = out / (arch + "-help.lean")
    dest.write_text(source + "".join(f"#print axioms {n}\n" for n in proofs) + "end Checked\n")
    check_lean(dest, proofs)
    print(arch, len(hits), "help expressions and a changed usage literal")
    return hits
