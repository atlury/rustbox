"""Check complete straight-line diagnostic bodies against explicit byte/exit contracts.

Assume well-typed Rust, successful allocations, standard Vec/slice and BytePiece
semantics. Helpers are universally quantified. Wrapper calls use their contracts
which must also pass in the same invocation.
"""
import ast
import re

from fragments import octets
from help_text import mir_text
from values import bodies, check_lean, declarations, here, instructions

sys = "&mut rustbox_sys::primitives::Sys"
locale = "rustbox_primitive_core::locale::LocaleKind"
option = "core::option::Option::<i32>::"
vec = "alloc::vec::Vec<u8>"
cast = " as &[u8] (PointerCoercion(Unsize, Implicit))"
types = {"clos": "&{closure}", "detail": "&str", "old": "XargsExcl", "newOpt": "XargsExcl", "s": sys, "e": "core::option::Option<i32>", "n": "i32", "l": locale,
         "files": "&mut Files<'_>", "test": "&mut TestEval<'_, '_>", "ch": "u8",
         "dd": "&DdState<'_>", "find": "&mut FindCtx"}
lean_types = {"old": "B × B", "newOpt": "B × B", "e": "(Option Int)", "n": "Int", "l": "Nat", "ch": "UInt8"}


def text(s):
    return str(list(s.encode()))


# Operand roles in ABI order, expected stderr payload, result or state update.
hint = "h.fmt p none msg ++ h.hint p"
sep = text(": ")
core = {
    "fmt_quote_err": ("pre arg tail l", None, "data (pre ++ h.locale arg l ++ tail)"),
    **{name: ("p arg l", None, "data (h.fmt p none (" + text(msg) + " ++ h.locale arg l) ++ h.hint p)")
       for name, msg in (("format_missing_operand_after", "missing operand after "),
                         ("format_extra_operand", "extra operand "))},
}
seq = "parse_seq_format::{closure#0}"
checksum = "run_checksum_applet::{closure#3}"
attr = "run_attr::{closure#0}"
# Captured fields in MIR order. ATTR_USAGE is an abstract constant.
captures = {seq: ["arg", "l", "p"], checksum: ["l", "p"], attr: []}
contracts = {
    seq: ("clos s tail", "h.fmt p none (" + text("format ") + " ++ h.locale arg l ++ tail)", "absent"),
    checksum: ("clos s arg msg", "h.fmt p none (" + text("invalid length: ") +
               " ++ h.locale arg l), h.fmt p none msg", "code 1"),
    attr: ("clos s msg", "msg, usage", "code 1"),
    "errno": ("n", None, "data (" + text("rsync: Linux errno ") + " ++ h.decimal n)"),
    "err": ("n", None, "data (" + text("ldconfig: Linux errno ") + " ++ h.decimal n)"),
    "find_err": ("p detail", None, f"data (h.lossy p ++ {sep} ++ detail ++ [10])"),
    "emit_xargs_excl_warn": ("s old newOpt", text("xargs: warning: options ") + " ++ old.1 ++ "
                              + text(" and ") + " ++ newOpt.2 ++ "
                              + text(" are mutually exclusive, ignoring previous ")
                              + " ++ old.1 ++ " + text(" value\n"), "done"),
    "emit_stderr": ("s msg", "msg", "done"),
    "emit_err": ("s p e msg", "h.fmt p e msg", "code 1"),
    "err_try_help": ("s p msg", hint, "code 1"),
    "emit_try_error": ("p msg s", hint, "code 1"),
    "env_try_help": ("s p msg", hint, "code 125"),
    "syntax_err": ("p msg s", "h.fmt p none msg", "code 2"),
    "test_applet::syntax_err": ("test msg", "h.fmt p none msg", "code 2"),
    "dd::diagnose": ("dd s e msg", "h.fmt p e msg", "done"),
    "findutils::err_msg": ("find s msg", "msg", "findStatus 1"),
    "emit_path_errno": ("s p path n", f"p ++ {sep} ++ path ++ {sep} ++ h.strerror n ++ [10]", "done"),
    "emit_errno_msg": ("s msg n", f"msg ++ {sep} ++ h.strerror n ++ [10]", "done"),
    "emit_getopt_error": ("p msg s", f"p ++ {sep} ++ msg ++ [10] ++ h.hint p", "code 1"),
    "option_error": ("s p msg", f"p ++ {sep} ++ msg ++ " + text("\nTry `") + " ++ p ++ "
                     + text(" --help' for more information.\n"), "code 1"),
    "operand_error": ("msg path n", None, "data (msg ++ " + text(" `") + " ++ path ++ "
                      + text("': ") + " ++ h.strerror n)"),
    "emit_numeric_err": ("arg msg p l s", f"h.fmt p none (h.locale arg l ++ {sep} ++ msg)", "done"),
    "emit_qmsg": ("s p e q tail", "h.fmt p e (q ++ tail)", "done"),
    "emit_path_err": ("s p pre path e l", "h.fmt p e (pre ++ h.shell path l)", "done"),
    "emit_pair_err": ("s p pre a mid b tail e l",
                      "h.fmt p e (pre ++ h.shell a l ++ mid ++ h.shell b l ++ tail)", "done"),
    "emit_not_dir": ("files p path l", "h.fmt p none (h.shell path l ++ "
                     + text(" exists but is not a directory") + ")", "done"),
    "emit_quoted_err": ("s p pre path l", "h.fmt p none (pre ++ h.styleLocale path l)", "done"),
    "emit_cannot_access": ("s p path n l", "h.fmt p (some n) (" + text("cannot access ")
                           + " ++ h.styleShell path l)", "done"),
    "emit_cannot_remove": ("p path n l s", "h.fmt p (some n) (" + text("cannot remove ")
                           + " ++ h.shell path l)", "rmError"),
    "emit_bad_date": ("s p arg l", "h.fmt p none (" + text("invalid date format ")
                      + " ++ h.locale arg l)", "code 1"),
    "emit_invalid_arg": ("p arg l s", "h.fmt p none (" + text("invalid argument ")
                         + " ++ h.locale arg l) ++ h.hint p", "code 1"),
    "emit_ws_opt_err": ("s p ch l", "h.fmt p none (" + text("invalid option -- ")
                        + " ++ h.locale [ch] l) ++ h.fmt p none " +
                        text("use -[v]S to pass options in shebang lines") + " ++ h.hint p", "code 125"),
}


def require(ok, why):
    if not ok:
        raise ValueError(("unrecognized diagnostic", why))


def operands(sig, name, roles, finish):
    args = ", ".join(f"_{i}: {types.get(a, '&[u8]')}" for i, a in enumerate(roles, 1))
    ret = {"code": "i32", "rmError": "RmStatus", "data": vec}.get(finish.split()[0], "()")
    if name in captures:
        sig, count = re.subn(r"\{closure@applets/primitives/src/\.\./ports/\w+\.rs:[0-9: ]+\}", "{closure}", sig)
        require(count == 1, sig)
        if name == seq:
            ret = "core::option::Option<SeqFormat>"
    if name in core:
        args, ret = args.replace(locale, "LocaleKind"), "Vec<u8>"
    if name in ("errno", "err"):
        ret = "alloc::string::String"
    require(sig == f"fn {name}({args}) -> {ret} {{", sig)
    return {f"_{i}": role for i, role in enumerate(roles, 1)}


def formatted(op, args, read):
    """Restrict fmt to literal runs and plain Display, including explicit reuse of slot 0."""
    m = re.fullmatch(r"Arguments::<'_>::new::<(\d+), (\d+)>", op)
    require(m and len(args) == 2 and re.fullmatch(r'const b"(?:[^"\\]|\\(?:[nrt"\\]|x[0-9a-f]{2}))*"', args[0]), op)
    data, values = ast.literal_eval(args[0][6:]), read(args[1])
    require(len(data) == int(m[1]) and isinstance(values, list) and len(values) == int(m[2]) > 0, op)
    pieces, cursor = [], 0
    while data != b"\0":
        if data.startswith(b"\xc8\0\0"):
            pieces.append(values[0])
            data = data[3:]
        elif data.startswith(b"\xc0"):
            require(cursor < len(values), op)
            pieces.append(values[cursor])
            cursor += 1
            data = data[1:]
        else:
            require(data and 0 < data[0] < min(len(data), 128), op)
            pieces.append(str(list(data[1:1+data[0]])))
            data = data[1+data[0]:]
    require(cursor == len(values), op)
    return "(" + " ++ ".join(pieces) + ")"


def run(name, g, inputs, fields):
    slots = inputs.copy()
    used = set(slots)
    writes, finish = [], "done"

    def read(arg):
        if arg.startswith("move "):
            return slots.pop(arg[5:])
        if arg.startswith("copy "):
            return slots[arg[5:]]
        if name == attr and arg == "const ports::attr_tools::ATTR_USAGE":
            return "usage"
        if arg == "const " + (option if name not in core else "Option::<i32>::") + "None":
            return "none"
        if m := re.fullmatch(r"const (b" + mir_text + ")", arg):
            return str(octets(m[1]))
        if m := re.fullmatch(r"const (\d+)_u8", arg):
            return f"[{m[1]}]"
        raise ValueError(arg)

    def assign(expr):
        if m := re.fullmatch(r"\[(move _\d+(?:, move _\d+)*)\]", expr):
            return list(map(read, m[1].split(", ")))
        if m := re.fullmatch(r"copy \((_\d+)\.([01]): &str\)", expr):
            require(name == "emit_xargs_excl_warn", expr)
            return slots[m[1]] + (".1" if m[2] == "0" else ".2")
        if name in captures and (m := re.fullmatch(r"copy \(\*(_\d+)\)", expr)):
            require(slots.pop(m[1]) == "locale_ref", expr)
            return "l"
        if expr.startswith("&mut "):
            require(expr[5:] in slots and expr[5:] not in inputs, expr)
            return expr[5:]
        if expr == "&(*_1)" and name == "emit_stderr":
            return slots["_1"]
        if expr.startswith("&_"):
            return slots[expr[1:]]
        if expr.endswith(cast):
            return read(expr[:-len(cast)])
        if expr == "[copy _3]" and name == "emit_ws_opt_err":
            return "[ch]"
        if m := re.fullmatch(re.escape(option) + r"Some\((copy _\d+)\)", expr):
            return f"(some {read(m[1])})"
        if m := re.fullmatch(r"no_retag copy \(\(\*_1\)\.(\d+): (.+)\)", expr):
            if name in captures:
                role = captures[name][int(m[1])]
                require(m[2] == ("&" + locale if role == "l" else "&[u8]"), expr)
                return "locale_ref" if role == "l" else role
            field = fields[inputs["_1"]][int(m[1])]
            return {("program_name", "&[u8]"): "p", ("sys", sys): "s"}[field, m[2]]
        raise ValueError(expr)

    def call(op, args):
        if name in core:
            op = re.sub(r"^([<]?)Vec(?=<|::<)", r"\1alloc::vec::Vec", op)
        if op == "alloc::vec::Vec::<u8>::new" and not args:
            return "[]"
        require(op not in ("styleShell", "styleLocale"), op)
        if op == "quote_with_style":
            require(len(args) == 3, op)
            op = {"const ShellEscapeAlways": "styleShell", "const Locale": "styleLocale"}[args.pop(1)]
        if m := re.fullmatch(r"<\[u8; (\d+)\] as Index<RangeFull>>::index", op):
            require(len(args) == 2 and args[1] == "const RangeFull" and
                    len(octets(args[0].removeprefix("const "))) == int(m[1]), args)
            return read(args[0])
        if op.startswith("Arguments::"):
            return formatted(op, args, read)
        a = list(map(read, args))
        if op == "alloc::string::String::from_utf8_lossy":
            [path] = a
            return f"(h.lossy {path})"
        if op.startswith("core::fmt::rt::Argument::<'_>::new_display::"):
            [x] = a
            ty = op.split("new_display::")[1]
            require(ty in ("<i32>", "<Cow<'_, str>>", "<&str>"), op)
            return f"(h.decimal {x})" if ty == "<i32>" else x
        if op in ("XargsExcl::names", "alloc::fmt::format", "must_use::<alloc::string::String>",
                  "alloc::string::String::into_bytes", "alloc::string::String::as_bytes"):
            [value] = a
            return value
        if op in ("alloc::slice::<impl [u8]>::to_vec", "<alloc::vec::Vec<u8> as Deref>::deref",
                  "<alloc::vec::Vec<u8> as From<&[u8]>>::from"):
            [value] = a
            return value
        if op == "<Files<'_> as DerefMut>::deref_mut" and a == ["files"]:
            return "s"
        if op in ("quote_shell_escape_always", "quote_locale", "styleShell", "styleLocale"):
            path, loc = a
            style = {"quote_shell_escape_always": "shell", "quote_locale": "locale"}.get(op, op)
            return f"(h.{style} {path} {loc})"
        if op == "format_error":
            p, err, msg = a
            return f"(h.fmt {p} {err} {msg})"
        if op in ("emit_stderr", "rustbox_sys::primitives::Sys::write_stderr"):
            s, msg = a
            require(s == "s" and (op == "emit_stderr") == (name != "emit_stderr"), op)
            writes.append(msg)
            return
        if op in ("emit_err", "err_try_help", "emit_path_err"):
            # Only compose these checked dependencies. Never accept a recursive call.
            caller = {"emit_err": "emit_bad_date", "err_try_help": "emit_invalid_arg",
                      "emit_path_err": "emit_cannot_remove"}
            require(caller[op] == name or (op == "emit_err" and name in (seq, checksum)), op)
            require(a.pop(0) == "s", op)
            if op == "emit_path_err":
                p, pre, path, err, loc = a
                writes.append(f"h.fmt {p} {err} ({pre} ++ h.shell {path} {loc})")
                return
            if op == "emit_err":
                p, err, msg = a
                writes.append(f"h.fmt {p} {err} {msg}")
            else:
                p, msg = a
                writes.append(f"h.fmt {p} none {msg} ++ h.hint {p}")
            return None if name == seq else "code 1"
        dst, chunk = a
        if op == "append_try_help":
            chunk = f"h.hint {chunk}"
        elif op == "append_strerror":
            chunk = f"h.strerror {chunk}"
        elif m := re.fullmatch(r"<alloc::vec::Vec<u8> as PushBytesExt>::push_piece::<&(?:\[u8(?:; (\d+))?\]|alloc::vec::Vec<u8>)>", op):
            if m[1]:
                require(len(octets(args[1].removeprefix("const "))) == int(m[1]), args)
        elif op not in ("alloc::vec::Vec::<u8>::push", "alloc::vec::Vec::<u8>::extend_from_slice"):
            raise ValueError(op)
        slots[dst] = f"({slots[dst]} ++ {chunk})"

    for i, block in enumerate(g):
        if name == "emit_getopt_error" and i == 0:
            require(block == ["_7 = PtrMetadata(copy _1);", "_8 = PtrMetadata(copy _2);",
                              "_6 = Add(move _7, move _8);", "_5 = Add(move _6, const 64_usize);",
                              "_4 = alloc::vec::Vec::<u8>::with_capacity(move _5) -> [return: bb1, unwind unreachable];"], name)
            slots["_4"] = "[]"
            used.update(("_4", "_5", "_6", "_7", "_8"))
            continue
        for instruction in block[:-1]:
            if m := re.fullmatch(r"\(\(\*_1\)\.(\d+): i32\) = const (\d+)_i32;", instruction):
                require(name == "findutils::err_msg" and fields["find"][int(m[1])] == "exit_status"
                        and writes and finish == "done", instruction)
                finish = "findStatus " + m[2]
                continue
            m = re.fullmatch(r"(_\d+) = (.+);", instruction)
            require(m and m[1] not in used, instruction)
            dst, expr = m.groups()
            used.add(dst)
            if dst != "_0":
                slots[dst] = assign(expr)
            elif rc := re.fullmatch(r"const (\d+)_i32", expr):
                finish = "code " + rc[1]
            elif name == seq and expr == "core::option::Option::<SeqFormat>::None":
                finish = "absent"
            elif expr == "const RmStatus::Error":
                finish = "rmError"
            else:
                finish = "data " + read(expr)
        if i == len(g)-1:
            require(block == block[:-1] + ["return;"], name)
            continue
        edge = f" -> [return: bb{i+1}, unwind unreachable];"
        require(block and block[-1].endswith(edge), name)
        op = block[-1][:-len(edge)]
        if m := re.fullmatch(r"drop\((_\d+)\)", op):
            require(m[1] not in inputs, op)
            slots.pop(m[1])
            continue
        m = re.fullmatch(r"(_\d+) = ([^(]+)\((.*)\)", op)
        require(m and m[1] not in used, op)
        used.add(m[1])
        value = call(m[2], re.split(r", (?=move |copy |const )", m[3]) if m[3] else [])
        if m[1] == "_0":
            if name in ("errno", "err", "find_err"):
                finish = "data " + value
            else:
                require(value == "code 1", op)
                finish = value
        elif value is not None:
            slots[m[1]] = value
    live = slots.keys() - inputs.keys()
    if name in ("err", "errno", "find_err", "emit_xargs_excl_warn"):
        require(all(isinstance(slots[k], list) or slots[k] in ("old", "newOpt", "old.1", "newOpt.2") for k in live), live)
    elif name == "emit_ws_opt_err":
        require(live == {"_13", "_14"} and slots["_13"] == slots["_14"] == "[ch]", name)
    else:
        require(g and not live, (name, live))
    return "[" + ", ".join(writes) + "]", finish


def validate(arch, files, out):
    source = (here / "text_ops.lean.in").read_text()
    tables = declarations(out / (arch + ".types"))
    hits, proofs = {}, []
    for path in files:
        crate = path.name.split("-")[0]
        if crate not in ("rustbox_primitives", "rustbox_primitive_core"):
            continue
        text = path.read_text()
        table = tables[path.stem]
        for pos, raw, body in bodies(text):
            sig = re.sub(r"::<impl at applets/primitives/src/\.\./ports/[^>]+>", "", raw)
            name = sig[3:].split("(")[0]
            specs = core if crate == "rustbox_primitive_core" else contracts
            if name not in specs:
                continue
            roles, msg, finish = specs[name]
            inputs = operands(sig, name, roles.split(), finish)
            fields = {}
            for role, record in (("find", "findutils::FindCtx"), ("dd", "dd::DdState"), ("test", "test_applet::TestEval")):
                if role in inputs.values():
                    [[desc]] = table["ports::" + record]
                    require(desc.startswith("named "), desc)
                    fields[role] = desc.split()[1:]
            try:
                actual, result = run(name, instructions(body), inputs, fields)
            except (KeyError, IndexError, TypeError) as exc:
                raise ValueError(("invalid diagnostic operand", name)) from exc
            expected = "[]" if msg is None else f"[{msg}]"
            proof = "diag_" + (name.split("::")[0] if name in captures else name.replace("::", "_"))
            args = " (h : Helpers)" if "h." in expected + finish else ""
            extra = ["usage"] if name == attr else captures.get(name, [])
            for role in roles.split() + extra:
                if role in ("clos", "s", "files", "find"):
                    continue
                role = "p" if role in ("test", "dd") else role
                args += f" ({role} : {lean_types.get(role, 'B')})"
            source += (f"theorem {proof} (prior : List B){args} : Expected prior {expected} (.{finish}) "
                       f"(prior ++ {actual}, .{result}) := exact_trace _ _ _\n")
            proofs.append(proof)
            hits[path.name, text.count("\n", 0, pos)+1, raw] = "text_ops", proof
            if name == "env_try_help":
                _, wrong = run(name, instructions(body.replace("125_i32", "1_i32")), inputs, fields)
                proofs.append("wrong_env_status")
                source += f"theorem wrong_env_status : Finish.{wrong} ≠ Finish.code 125 := by decide\n"
            if name == "emit_getopt_error":
                changed, _ = run(name, instructions(body.replace("10_u8", "13_u8")), inputs, fields)
                proofs.append("wrong_getopt_newline")
                source += (f"theorem wrong_getopt_newline (h : Helpers) (p msg : B) : {changed} ≠ {expected} := by\n"
                           "  simp [List.append_assoc]\n")
    if len(hits) != len(contracts)+len(core) or len(set(proofs)) != len(hits)+2:
        raise ValueError(("incomplete diagnostic proofs", proofs))
    dest = out / (arch + "-text-ops.lean")
    dest.write_text(source + "".join(f"#print axioms {n}\n" for n in proofs) + "end Checked\n")
    check_lean(dest, proofs)
    print(arch, len(hits), "diagnostics and two disagreement witnesses")
    return hits
