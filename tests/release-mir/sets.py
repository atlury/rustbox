"""Independent sets for the release's direct multi-way membership tests."""
import re

from values import bodies, check_lean, here, instructions

space = b" \t\n\v\f\r"
base_acl = [1, 4, 32]  # owner, owning group, other
# Name after stripping the impl location, operand type, and complete accepted set.
contracts = {
    "rustbox_awk": {"do_printf#2": ("&u8", b"hlLztj")},
    "rustbox_core": {"versions#2": ("&SectionHeader", [0x6ffffffd, 0x6ffffffe])},
    "rustbox_fetch": {"resolve_redirect_url#1": ("&u8", b"/?#")},
    "rustbox_flex": {"pattern::group#2": ("&&u8", b"?+*"), "pattern_end#0": ("&u8", b":.=")},
    "rustbox_grep": {"compare::execute#2#3": ("&u8", b"\t\n\r")},
    "rustbox_pkgconf": {"requirements#0": ("char", b"<>=!")},
    "rustbox_primitive_core": {"is_blank": ("u8", b" \t")},
    "rustbox_primitives": {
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


def arms(body, ty, closure):
    g = instructions(body)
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
            actual = arms(body, ty, closure)
            proof = "accept_" + re.sub(r"::|#", "_", name)
            hits[path.name, text.count("\n", 0, pos)+1, sig] = "set", proof
            proofs.append(proof)
            source += (f"theorem {proof} (n : Nat) : ({actual} : List Nat).any (· == n) = true ↔ "
                       f"n ∈ ({sorted(allowed)} : List Nat) := membership _ _ (by decide) n\n")
            if name == "is_c_space":
                bad = arms(body.replace("11: bb2, ", ""), ty, closure)
                proofs.append("missing_vertical_tab")
                source += (f"theorem missing_vertical_tab : ({bad} : List Nat).any (· == 11) = false ∧ "
                           f"11 ∈ ({sorted(allowed)} : List Nat) := by decide\n")
    if len(hits) != sum(map(len, contracts.values())) or len(set(proofs)) != len(hits)+1:
        raise ValueError(("incomplete membership check", proofs))
    dest = out / (arch + "-sets.lean")
    dest.write_text(source + "".join(f"#print axioms {n}\n" for n in proofs) + "end Checked\n")
    check_lean(dest, proofs)
    print(arch, len(hits), "membership decisions and one disagreement witness")
    return hits
