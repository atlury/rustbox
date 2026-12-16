"""Translate side-effect-free byte predicates to Lean and check every input."""
import re
import string
from itertools import groupby

from fragments import octets
from sets import space, contracts as sets
from values import bodies, instructions, check_lean, source

all_bytes = bytes(range(256))
digit = string.digits.encode()
alpha = string.ascii_letters.encode()
alnum = alpha + digit
word = alnum + b"_"
control = all_bytes[:32] + b"\x7f"
graphic = all_bytes[33:127]
printable = b" " + graphic
quote = control + b'"\\'
octal = b"01234567"


def outside(keys):
    return bytes(x for x in all_bytes if x not in keys)


# Keys identify the consuming function and closure. Values specify accepted bytes.
rules = {
    "rustbox_fetch": {
        "http_client::parse#0 resolve_redirect_url#0": control + b" ",
        "http_client::parse#8": b"/\\?@[]:",
        "validate_method_token#0 parse_response_head#2": alnum + b"!#$%&'*+-.^_\x60|~",
        "validate_header_value#0": control.replace(b"\t", b""),
        "rsa_verify_pkcs1_digest#0": b"\xff"},
    "rustbox_tar": {"parse_u64#0 parse_i64#0": all_bytes[128:]},
    "rustbox_accounts": {"add#2#0": outside(graphic) + b":'\"\\$%"},
    "rustbox_jq": {"is_ident_start": alpha + b"_", "is_ident_cont": word},
    "rustbox_init_core": {"valid_name#0": word + b"-"},
    "rustbox_archive": {"manage#0": word},
    "rust_init": {"modules::add#0 is_safe_tty_subpath#2": word + b"-",
                  "eligible_child#2": outside(b"ZXx"), "parse#1": digit + b"*/,-",
                  "getty#1": alnum + b"-"},
    "rustbox_primitives": {
        "comm::run#3": b"\x80\x81", "incomplete_mb_tail#0": all_bytes[128:192],
        "cut::run#2#0": b" \t", "ends::run#2": b"qv",
        "FileLines::next#0 FileLines::next#1 leading#0 env::run#12": space,
        "ParagraphStream::next#0 parasplit::new#0 ptx::trim#0 ptx::run#16 "
        "dircolors::trim#0 dircolors::trim#1": outside(space),
        "flock#2": digit + b".", "ldconfig::valid#1": graphic.replace(b"/", b""),
        "join::run#3": b"\x81\x82", "scan_ident_into#0": outside(word),
        "pinky#1": b"ls", "pr::run#7": b"tT", "ptx::run#3": b"\1OT",
        "detect_text_encoding#0": outside(all_bytes[128:160]), "parse_perm_pred#2": octal,
        "encode_attr_val#0": printable + b"\t\n\r", "is_dash_mode#0": octal + b"rwxXstugoa,+-=",
        "key#0": alnum + all_bytes[128:], "validate_file_name#0": outside(word + b"/.-"),
        "valid_digest_digits#0": alnum + b"+/", "mount#1": outside(b"Mnvf"),
        "mount#3": outside(b"tvn"), "sysctl#2": b"./", "sysctl#5": control + b"=",
        "pci#4#0": outside(string.hexdigits.encode() + b".:"), "dmesg#8": digit + b". ",
        "part_type#2": b"\x82\x83\xef\x0c\x0b"},
    "rustbox_awk": {"parse_strtonum#2": octal, "valid_float_format#0": digit + b".+- #",
                    "operand_assign#0": word},
    "rustbox_grep": {"find#0": word},
    "diffy": {"byte_needs_quoting escaped_filename#1": quote, "quote_path#0": outside(graphic) + quote},
    "rustbox_primitive_core": {
        "is_octal_digit is_octal": octal, "is_printable_ascii": printable,
        "is_printable_iso88591": printable + all_bytes[160:],
        "is_simple_unquoted_byte": word + b"%+,-./:]", "split_tokens#1": digit + b"-",
        "needs_filename_escape#0": b"\\\n\r", "unblank#0": outside(b" \t"), "posix_class#6": space, "posix_class#7": b" \t",
        "posix_class#8": control, "posix_class#9": printable, "posix_class#10": graphic},
    "rustbox_sedes": {"is_word_byte is_word": word},
    "rustbox_sys": {"environment::metadata#0": b" "},
    "rustbox_strings": {"printable": printable + b"\t"},
    "rustbox_bison": {"read#3": word + b"* \t\n\r\f", "action#0": digit + b"$-",
                      "char_code#0": octal, "symbol#1": alpha + b"_", "identifier#0 emit#2": word},
    "compcol": {"starts_frame": b"\4" + all_bytes[80:96], "x86_test86": b"\0\xff"},
    "rustbox_bc": {"decimal::parse_radix_literal#0": digit + b"."},
}

# Pure callees, with their contract assumed at the call boundary.
calls = {"is_ascii_digit": digit, "is_ascii_alphabetic": alpha, "is_ascii_alphanumeric": alnum,
         "is_ascii_control": control, "is_ascii_graphic": graphic, "is_ascii_whitespace": b" \t\n\r\f",
         "is_ascii_hexdigit": string.hexdigits.encode(), "is_ident_cont": word,
         "is_portable_byte": word + b"/.-", "is_base64_char": alnum + b"+/",
         "byte_needs_quoting": quote, "ptx::space": space, "dircolors::space": space}
for group in sets.values():
    for name in ("is_c_space", "is_fmt_whitespace_byte", "is_tchar", "is_blank", "supported"):
        if name in group:
            calls[name] = group[name][1]


def member(x, keys):
    terms = []
    for _, items in groupby(enumerate(sorted(set(keys))), lambda p: p[1]-p[0]):
        ns = [n for _, n in items]
        terms.append(f"({x} == {ns[0]})" if len(ns) == 1 else f"({ns[0]} ≤ {x} && {x} ≤ {ns[-1]})")
    return "(" + " || ".join(terms) + ")"


def promoted(text, key, inclusive):
    # rustc abbreviates the defining path in a promoted item's header.
    matches = [s for s in re.findall(r"^const ([^\n]+::promoted\[\d+\]): &core::ops::Range(?:Inclusive)?<u8> = \{$", text, re.M)
               if key == s or key.endswith("::" + s)]
    name, = matches
    code = instructions(text.split("\nconst " + name + ":", 1)[1].split("\n", 1)[1].split("\n}", 1)[0] + "\n")
    if inclusive:
        (ctor,), tail = code
        if tail != ["_0 = &_1;", "return;"]:
            raise ValueError(tail)
        m = re.fullmatch(r"_1 = core::ops::RangeInclusive::<u8>::new\(const (\d+)_u8, const (\d+)_u8\)"
                         r" -> \[return: bb1, unwind unreachable\];", ctor.replace("u8::MAX", "255_u8"))
    else:
        (ctor, ref, ret), = code
        if (ref, ret) != ("_0 = &_1;", "return;"):
            raise ValueError(code)
        m = re.fullmatch(r"_1 = core::ops::Range::<u8> \{ start: const (\d+)_u8, end: const (\d+)_u8 \};", ctor.replace("u8::MAX", "255_u8"))
    return range(int(m[1]), int(m[2]) + inclusive)


def translate(graph, arg, text, numeric=None):
    seen = set()

    def walk(i, env, path):
        if i in path:
            raise ValueError("cycle")
        seen.add(i)

        def go(target):
            return walk(int(target), env.copy(), path | {i})

        def read(s):
            if s.startswith("const "):
                if numeric == "dict" and (n := re.fullmatch(r"const (\d+)_u64", s)):
                    return n[1]
                if re.fullmatch(r"const \d+_u8", s):
                    return s[6:-3]
                return {"true": "1", "false": "0", "u8::MAX": "255"}[s[6:]]
            m = re.fullmatch(r"(?:(?:no_retag )?copy |move |&)(?:\(\*)?(_\d+)\)?", s)
            return env[m[1]]

        def rhs(s):
            if numeric == "dict":
                if s == "Result::<u32, error::Error>::Err(const error::Error::Corrupt)":
                    return "0"
                if s == "Result::<u32, error::Error>::Ok(const u32::MAX)":
                    return "4294967296"
                if m := re.fullmatch(r"Result::<u32, error::Error>::Ok\((move _\d+)\)", s):
                    return f"({read(m[1])} + 1)"
                if m := re.fullmatch(r"(copy _\d+) as u(32|64) \(IntToInt\)", s):
                    return f"({read(m[1])} % 2^{m[2]})"
                if m := re.fullmatch(r"(Add|BitAnd|BitOr|Div|Shl)\(((?:move|copy) _\d+|const \d+_u64), "
                                     r"((?:move|copy) _\d+|const \d+_u64)\)", s):
                    op = {"Add":"+", "BitAnd":"&&&", "BitOr":"|||", "Div":"/", "Shl":"<<<"}[m[1]]
                    a, b = read(m[2]), read(m[3])
                    if op == "/" and (not b.isdecimal() or int(b) == 0):
                        raise ValueError(s)
                    if op == "<<<":
                        b = f"({b} % 64)"
                    return f"(({a} {op} {b}) % 2^64)"
            elif numeric:
                if val := re.fullmatch(r"const (\d+)_u32", s):
                    return val[1]
                if m := re.fullmatch(r"(Add|Sub)\((.+), (const \d+_u8)\)", s):
                    a, b = read(m[2]), read(m[3])
                    return f"(({a} + {b}) % 256)" if m[1] == "Add" else f"(({a} + 256 - {b}) % 256)"
                if m := re.fullmatch(r"<u32 as From<u8>>::from\((move _\d+)\)", s):
                    return read(m[1])
                # Encode None by 0 and Some n by n+1.
                if re.fullmatch(r"const (?:core::option::)?Option::<u(?:8|32)>::None", s):
                    return "0"
                if m := re.fullmatch(r"(const )?(?:core::option::)?Option::<u(?:8|32)>::Some\((.+)\)", s):
                    return f"({read((m[1] or '')+m[2])} + 1)"
            if m := re.fullmatch(r"(Eq|Ne|Lt|Le|Ge|Gt|BitAnd)\((.+), (.+)\)", s):
                a, b = read(m[2]), read(m[3])
                if m[1] == "BitAnd":
                    return f"({a} &&& {b})"
                op = {"Eq":"=", "Ne":"≠", "Lt":"<", "Le":"≤", "Ge":"≥", "Gt":">"}[m[1]]
                return f"(if {a} {op} {b} then 1 else 0)"
            if m := re.fullmatch(r"copy (_\d+)\[0 of 1\]", s):
                return str(env[m[1]][0])
            if m := re.fullmatch(r"Not\((.+)\)", s):
                return f"(1 - {read(m[1])})"
            if m := re.fullmatch(r'(b".*") as &\[u8\] \(PointerCoercion\(Unsize, Implicit\)\)', s.removeprefix("const ")):
                return octets(m[1])
            if m := re.fullmatch(r"core::slice::<impl \[u8\]>::contains\((.+), (.+)\)", s):
                keys, x = read(m[1]), read(m[2])
            elif m := re.fullmatch(r"core::ops::Range(Inclusive)?::<u8>::contains::<u8>\(const (.+), (.+)\)", s):
                keys, x = promoted(text, m[2], bool(m[1])), read(m[3])
            elif m := re.fullmatch(r"(?:core::num::<impl u8>::)?([\w:]+)\((.+)\)", s):
                keys, x = calls[m[1]], read(m[2])
            else:
                return read(s)
            return f"(if {member(x, keys)} then 1 else 0)"

        for j, line in enumerate(graph[i]):
            if j == len(graph[i])-1:
                if line == "return;":
                    return env["_0"]
                if m := re.fullmatch(r"goto -> bb(\d+);", line):
                    return go(m[1])
                if m := re.fullmatch(r"switchInt\((.+)\) -> \[((?:\d+: bb\d+, )+)otherwise: bb(\d+)\];", line):
                    result = go(m[3])
                    for key, target in re.findall(r"(\d+): bb(\d+)", m[2]):
                        result = f"(if {read(m[1])} = {key} then {go(target)} else {result})"
                    return result
                m = re.fullmatch(r"(_\d+) = (.+) -> \[return: bb(\d+), unwind unreachable\];", line)
                if not m:
                    raise ValueError(line)
                if m[2].startswith("core::num::<impl u32>::to_le_bytes("):
                    n = re.fullmatch(r"core::num::<impl u32>::to_le_bytes\(const (\d+)_u32\)", m[2])
                    env[m[1]] = int(n[1]).to_bytes(4, "little")
                else:
                    env[m[1]] = rhs(m[2])
                return go(m[3])
            dst, val = line[:-1].split(" = ", 1)
            env[dst] = rhs(val)
        raise ValueError(i)

    result = walk(0, {arg: "x"}, set())
    if len(seen) != len(graph):
        raise ValueError("unvisited blocks")
    return result if numeric else f"({result} == 1)"


def validate(arch, files, out):
    expected = {(c, name): keys for c, groups in rules.items() for names, keys in groups.items() for name in names.split()}
    hits, proofs, witnesses = {}, {}, {}
    required = set(expected)
    for f in files:
        crate = f.name.split("-")[0]
        if crate not in rules:
            continue
        text = f.read_text()
        for pos, sig, body in bodies(text):
            if not re.search(r"(?:\(_1: |}, _2: )&{0,2}u8\) -> bool \{$", sig):
                continue
            name = re.sub(r"(?:^|::)<impl at [^>]+>::", lambda m: "::" if m[0].startswith("::") else "", sig[3:].split("(")[0])
            name = re.sub(r"::\{closure#(\d+)\}", r"#\1", name)
            if name.startswith("parasplit::next"):
                impl = re.search(r"<impl at ([^:]+):(\d+):", sig)
                line = source(impl[1])[int(impl[2])-1]
                name = name.replace("parasplit", re.search(r"impl Iterator for (\w+)", line)[1])
            if (crate, name) not in required:
                continue
            spec = member("x", expected.pop((crate, name)))
            arg = "_2" if "#" in name else "_1"
            actual = translate(instructions(body), arg, text)
            if name in ("incomplete_mb_tail#0", "parse_perm_pred#2"):
                old, new, x = ("192_u8", "128_u8", 192) if name.startswith("incomplete") else ("55_u8", "56_u8", 56)
                bad = translate(instructions(body.replace(old, new)), arg, text)
                witnesses[f"wrong_byte_{x}"] = f"(let x : Nat := {x}; {bad} ≠ {spec})"
            proof = proofs.setdefault((actual, spec), f"byte_rule_{len(proofs)}")
            hits[f.name, text.count("\n", 0, pos)+1, sig] = "byte_rule", proof
    if expected:
        raise ValueError(expected.keys())
    dest = out / (arch+"-byte-rules.lean")
    with dest.open("w") as stream:
        stream.write("""import Std
namespace Checked
set_option maxRecDepth 4096
set_option maxHeartbeats 2000000
private theorem exhaustive (f g : Nat → Bool)
    (h : (List.range 256).all (fun x => f x == g x) = true) (x : Nat) (hx : x < 256) :
    f x = g x := eq_of_beq (List.all_eq_true.mp h x (List.mem_range.mpr hx))
""")
        for (actual, spec), proof in proofs.items():
            stream.write(f"theorem {proof} (x : Nat) (hx : x < 256) : {actual} = {spec} :=\n"
                         f"  exhaustive (fun x => {actual}) (fun x => {spec}) (by decide +kernel) x hx\n"
                         f"#print axioms {proof}\n")
        for name, disagreement in witnesses.items():
            stream.write(f"theorem {name} : {disagreement} := by decide\n#print axioms {name}\n")
    check_lean(dest, [*proofs.values(), *witnesses])
    print(arch, len(hits), "byte predicates,", len(proofs), "distinct exhaustive proofs")
    return hits
