"""Independent sets for the release's switches and ASCII token predicates."""
import re, string

from fragments import mir_text, octets

from values import bodies, check_lean, here, instructions

space = b" \t\n\v\f\r"
base_acl = [1, 4, 32]  # owner, owning group, other
# Name after stripping the impl location, operand type, and complete accepted set.
contracts = {
    "rustbox_archive": {"eq_mod_name#0": ("(&u8, &u8)", [45, 95])},
    "rustbox_awk": {"do_printf#2": ("&u8", b"hlLztj")},
    "rustbox_core": {"versions#2": ("&SectionHeader", [0x6ffffffd, 0x6ffffffe])},
    "rustbox_fetch": {"resolve_redirect_url#1": ("&u8", b"/?#")},
    "rustbox_flex": {"pattern::group#2": ("&&u8", b"?+*"), "pattern_end#0": ("&u8", b":.=")},
    "rustbox_grep": {"compare::execute#2#3": ("&u8", b"\t\n\r")},
    "rustbox_pkgconf": {"requirements#0": ("char", b"<>=!")},
    "rustbox_primitive_core": {
        "is_blank": ("u8", b" \t"),
        "is_minimal_acl#0": ("&PosixAclEntry", [2, 8, 16]),
        "has_named_acl_entries#0": ("&PosixAclEntry", [2, 8]),
    },
    "rustbox_primitives": {
        "mask_of#0": ("&&PosixAclEntry", [16]),
        "ranges#0": ("&u8", b", \t"),
        "is_fmt_whitespace_byte": ("u8", space),
        "join::run#1": ("&u8", b", \t"),
        "format_m4#5": ("&u8", b"-+ "),
        "is_c_space": ("u8", space),
        "run_setfacl#1": ("&PosixAclEntry", base_acl),
        "run_chacl#1#0": ("&PosixAclEntry", base_acl),
        "ignorable_traversal_errno": ("i32", [2, 20, 116]),  # ENOENT, ENOTDIR, ESTALE
        "dosync#0": ("i32", [22, 9, 21]),  # EINVAL, EBADF, EISDIR
        "nonexistent_file_errno": ("i32", [22, 2, 20, 84]),  # EINVAL, ENOENT, ENOTDIR, EILSEQ
        "vmstat#0": ("&u8", b"fs"),
        "partitions::is_extended": ("&partitions::MbrEntry", [0x05, 0x0f, 0x85, 0xc5, 0xd5]),
        "partitions::run#2": ("&u8", b"nq"),
        "supported": ("u8", [0x82, 0x83, 0xef, 0x0c, 0x0b]),
        "tsort::run#1": ("&u8", b" \t\n"),
        "uniq::slice#0": ("&u8", b" \t\n"),
    },
    "rustbox_sedes": {"compat::parse_seq#2": ("u8", space)},
    "rustbox_sys": {"password::finish#0": ("&u8", b"\0\r\n")},
}

# Extra punctuation beyond ASCII letters and digits. Negative predicates
# identify bytes needing quotes or bytes outside the accepted alphabet.
tokens = {
    "rustbox_awk": {"builtin#0": ("u8", b" \t+,-./:_"), "generated::operation#0": ("u8", b"+-./_")},
    "rustbox_bison": {"token#0": ("&u8", b"$%-.@_"), "symbol#2": ("&u8", b"-._")},
    "rustbox_elfedit": {"run#1#2": ("&u8", b"$-._")},
    "rustbox_fetch": {"is_tchar": ("u8", b"!#$%&'*+-.^_`|~")},
    "rust_init": {"dhcp::run#1": ("u8", b"-._")},
    "rustbox_pkgconf": {"valid_name#0": ("u8", b"+-._"), "render_msvc#0": ("u8", b"$()+,-./:=@^_~")},
    "rustbox_primitives": {
        "parts#4": ("&u8", b"-_"), "daemon#2": ("u8", b"-._"), "roff::run#0#0": ("&u8", b"+-._"),
        "domain#0": ("&u8", b"*-._"), "addresses#1": ("&u8", b"-."), "nft#2#0": ("&u8", b"-._"),
    },
}
negative = {"render_msvc#0", "domain#0", "addresses#1"}
for crate, tests in tokens.items():
    for name, (ty, extra) in tests.items():
        allowed = set((string.ascii_letters + string.digits).encode() + extra)
        if name in negative:
            allowed = set(range(256)) - allowed
        contracts.setdefault(crate, {})[name] = ty, allowed


def token(body, ty, closure, negate):
    g = instructions(body)
    arg = 2 if closure else 1
    flag = arg + 1
    tmp = flag + 1 + (ty == "u8")
    data = tmp + negate
    first = [f"_{flag+1} = &_{arg};"] if ty == "u8" else []
    second = [f"_{data+1} = &_{arg};"] if ty == "u8" else []
    byte = f"move _{flag+1}" if first else f"copy _{arg}"
    ptr = data+1 if second else arg
    if len(g) != 6 or not g[3]:
        raise ValueError("missing ASCII token blocks")
    literal = re.fullmatch(rf'_(\d+) = const (b{mir_text}) as &\[u8\] \(PointerCoercion\(Unsize, Implicit\)\);', g[3][0])
    if not literal or int(literal[1]) != data or g != [
        first + [f"_{flag} = core::num::<impl u8>::is_ascii_alphanumeric({byte}) -> [return: bb1, unwind unreachable];"],
        [f"switchInt(move _{flag}) -> [0: bb3, otherwise: bb2];"],
        [f"_0 = const {str(not negate).lower()};", "goto -> bb5;"],
        [g[3][0], *second, f"_{tmp if negate else 0} = core::slice::<impl [u8]>::contains(move _{data}, move _{ptr}) -> [return: bb4, unwind unreachable];"],
        ([f"_0 = Not(move _{tmp});"] if negate else []) + ["goto -> bb5;"], ["return;"]
    ]:
        raise ValueError("unexpected ASCII token predicate")
    extra = octets(literal[2])
    return [n for n in range(256) if (48 <= n <= 57 or 65 <= n <= 90 or 97 <= n <= 122 or n in extra) != negate]


def arms(body, ty, closure):
    g = instructions(body)
    if ty.endswith("PosixAclEntry") and "Eq(" in body:
        return acl_tags(g, ty)
    if g[1:] != [["_0 = const false;", "goto -> bb3;"], ["_0 = const true;", "goto -> bb3;"], ["return;"]]:
        raise ValueError("unexpected membership result blocks")
    addr = "_2" if closure else "_1"
    operand = {"&u8": "(*_2)", "&&u8": "(*_3)", "&SectionHeader": "((*_2).1: u32)",
               "&PosixAclEntry": "((*_2).0: u16)", "&partitions::MbrEntry": "((*_1).2: u8)"}.get(ty, addr)
    prefix = ["_3 = no_retag copy (*_2);"] if ty == "&&u8" else []
    expr = re.escape(f"switchInt(copy {operand})") + r" -> \[((?:\d+: bb2, )+)otherwise: bb1\];"
    m = re.fullmatch(expr, g[0][-1])
    if g[0][:-1] != prefix or not m:
        raise ValueError(("unexpected membership operand", g[0]))
    return sorted(map(int, re.findall(r"(\d+): bb2", m[1])))


def acl_tags(g, ty):
    """Each earlier equality jumps to the same true result."""
    keys = []
    if ty.startswith("&&"):
        if len(g) != 1 or g[0][:2] != ["_4 = no_retag copy (*_2);", "_3 = copy ((*_4).0: u16);"]:
            raise ValueError(g)
        tail, end = g[0][2:], "return;"
    else:
        n = len(g)-3
        end = f"goto -> bb{n+2};"
        if n < 1 or g[-1] != ["return;"] or g[n] != ["_0 = const true;", end]:
            raise ValueError(g)
        tail = g[n+1]
        for i, block in enumerate(g[:n]):
            prefix = [] if i else ["_3 = copy ((*_2).0: u16);"]
            other = i+1 if i+1 < n else n+1
            m = re.fullmatch(rf"switchInt\(copy _3\) -> \[(\d+): bb{n}, otherwise: bb{other}\];", block[-1])
            if not m or block[:-1] != prefix:
                raise ValueError(block)
            keys.append(int(m[1]))
    last = re.fullmatch(r"_0 = Eq\((?:copy|move) _3, const (\d+)_u16\);", tail[0])
    if not last or tail[1:] != [end]:
        raise ValueError(tail)
    return sorted(keys+[int(last[1])])


def module_byte_pair(body, proof, allowed):
    g = instructions(body)
    if len(g) != 7 or g[0][:-1] != [
        "_5 = no_retag copy (_2.0: &u8);", "_3 = copy (*_5);",
        "_6 = no_retag copy (_2.1: &u8);", "_4 = copy (*_6);"
    ] or g[6] != ["_0 = Eq(move _3, move _4);", "return;"]:
        raise ValueError(g)
    sides = []
    for i, reg, x in [(0, 3, "x"), (3, 4, "y")]:
        guard = re.fullmatch(rf"switchInt\(copy _{reg}\) -> \[(\d+): bb{i+1}, otherwise: bb{i+2}\];", g[i][-1])
        value = re.fullmatch(rf"_{reg} = const (\d+)_u8;", g[i+1][0])
        if not guard or not value or (i and len(g[i]) != 1) or g[i+1][1:] != g[i+2] or g[i+2] != [f"goto -> bb{i+3};"]:
            raise ValueError(g)
        sides.append(f"(if {x} = {guard[1]} then {value[1]} else {x})")
    return (f"theorem {proof} (x y : Nat) : {sides[0]} = {sides[1]} ↔ "
            f"x = y ∨ (x ∈ {allowed} ∧ y ∈ {allowed}) := by simp; split <;> split <;> omega\n")


def validate(arch, files, out):
    source = """import Std
namespace Checked
private theorem membership (keys allowed : List Nat) (h : keys = allowed) (n : Nat) :
    keys.any (· == n) = true ↔ n ∈ allowed := by simp [h]
"""
    hits, proofs = {}, []
    for path in files:
        crate = path.name.split("-")[0]
        if crate not in contracts:
            continue
        text = path.read_text()
        for pos, sig, body in bodies(text):
            name = re.sub(r"::<impl at [^>]+>", "", sig[3:].split("(")[0])
            name = re.sub(r"::\{closure#(\d+)\}", r"#\1", name)
            if name not in contracts[crate]:
                continue
            ty, allowed = contracts[crate][name]
            closure = "#" in name
            args = r"_1: (?:&(?:mut )?)?\{closure@[^}]+\}, _2: " if closure else "_1: "
            if not re.search(r"\(" + args + re.escape(ty) + r"\) -> bool \{$", sig):
                raise ValueError(sig)
            proof = "accept_" + re.sub(r"::|#", "_", name)
            hits[path.name, text.count("\n", 0, pos)+1, sig] = "set", proof
            proofs.append(proof)
            if name == "eq_mod_name#0":
                source += module_byte_pair(body, proof, allowed)
                continue
            actual = (token(body, ty, closure, name in negative) if name in tokens.get(crate, {})
                      else arms(body, ty, closure))
            source += (f"theorem {proof} (n : Nat) : ({actual} : List Nat).any (· == n) = true ↔ "
                       f"n ∈ ({sorted(allowed)} : List Nat) := membership _ _ (by decide) n\n")
            if crate == "rustbox_awk" and name == "builtin#0":
                bad = token(body.replace(":+,-", ":,-"), ty, closure, False)
                proofs.append("missing_plus")
                source += (f"theorem missing_plus : ({bad} : List Nat).any (· == 43) = false ∧ "
                           f"43 ∈ ({sorted(allowed)} : List Nat) := by decide\n")
            if name == "is_c_space":
                bad = arms(body.replace("11: bb2, ", ""), ty, closure)
                proofs.append("missing_vertical_tab")
                source += (f"theorem missing_vertical_tab : ({bad} : List Nat).any (· == 11) = false ∧ "
                           f"11 ∈ ({sorted(allowed)} : List Nat) := by decide\n")
    if len(hits) != sum(map(len, contracts.values())) or len(set(proofs)) != len(hits)+2:
        raise ValueError(("incomplete membership check", proofs))
    dest = out / (arch + "-sets.lean")
    dest.write_text(source + "".join(f"#print axioms {n}\n" for n in proofs) + "end Checked\n")
    check_lean(dest, proofs)
    print(arch, len(hits), "membership decisions and two disagreement witnesses")
    return hits
