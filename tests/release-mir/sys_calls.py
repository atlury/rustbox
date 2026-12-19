"""Release call boundaries. Trust validated MIR, Rust moves, errno as a
read of the post-call thread state, and returning callees. Include their
observable effects in the abstract result.
"""
import re
from json import dumps

from values import bodies, check_lean, here, instructions

unit = "Result<(), alloc::string::String>"
socket = "Result<RouteSocket, alloc::string::String>"
listing = "Result<Listing, alloc::string::String>"
disk = "Result<LockedDisk, alloc::string::String>"
opened = "Result<Option<Fd>, alloc::string::String>"
none = "Option::<i32>::None"
no = "Option::<bool>::Some(false)"

# Independent policies. Integers select caller arguments, literals include type.
forward = {
    "fork_child": ((), "i32", "fork"),
    "timeout::getpid": (("&Sys",), "i32", "getpid"),
    "rtnetlink::open": ((), socket, "RouteSocket::connect", "0_i32"),
    "rtnetlink::netfilter": ((), socket, "RouteSocket::connect", "12_i32"),
    "environment::get_niceness": (("&Sys",), "Result<i32, i32>", "Priority::get", "Priority::Process", "0_u32"),
    "environment::set_niceness": (("&Sys", "i32"), "Result<(), i32>", "Priority::set", "Priority::Process", "0_u32", 2),
    "environment::drop_exec_caps": (("&Sys",), unit, "limit_caps", "Startup::Ordinary"),
    "attributes::wall_time": ((), "Result<(i64, i64), i32>", "primitives::clock", "false"),
    "files::chmod_path": (("&Files<'_>", "&[u8]", "u32"), "Result<(), i32>", "Files::<'_>::install_metadata",
                          1, 2, "Option::<u32>::None", "Option::<u32>::None", 3),
    "entries::make_fifo": (("&Sys", "&[u8]", "u32", "bool"), "Result<(), i32>",
                           "entries::<impl Sys>::make_node", 1, 2, 3, 4, "EntryOp::Fifo", "0_u64"),
    "listing::prepare": (("&[&[u8]]", "bool", "bool", "bool"), listing, "Listing::prepare_for", 1, 2, 3, 4, "true", no),
    "listing::usage": (("&[&[u8]]", "bool"), listing, "Listing::prepare_for", 1, "true", "false", 2, "false", no),
    "split::inputs": (("&[u8]", "Option<&[u8]>"), "Result<(stream::Reader, Option<Pieces>), alloc::string::String>",
                      "Pieces::prepare", 1, 2, "false"),
    "transfer::fstat_fd": (("&Sys", "i32"), "Result<libc::stat, i32>", "stat_raw", 2),
    "transfer::read_stdin": (("&Sys", "&mut [u8]"), "Result<usize, i32>", "transfer::<impl Sys>::read_fd", 1, "0_i32", 2),
    "transfer::lseek_set": (("&Sys", "i32", "i64"), "Result<i64, i32>", "transfer::seek", 2, 3, "0_i32"),
    "transfer::lseek_cur": (("&Sys", "i32"), "Result<i64, i32>", "transfer::seek", 2, "0_i64", "1_i32"),
    "transfer::lseek_end": (("&Sys", "i32"), "Result<i64, i32>", "transfer::seek", 2, "0_i64", "2_i32"),
    "read_contents": (("stream::Reader",), "Result<alloc::vec::Vec<u8>, i32>", "read_limited", 1, "134217728_usize"),
    "rewrite::child": (("impl FnOnce() -> Result<(), String>",), "Result<i32, alloc::string::String>",
                       "rewrite::worker::<impl FnOnce() -> Result<(), String>>", "1_i32", 1),
    "pin_empty": ((), unit, "pin_metadata_page", none),
    "for_streams": (("&[&Fd]", "Option<&Fd>"), unit, "generator_streams", 1, 2, none),
    "sort_inputs": (("&[&[u8]]", "&[u8]"), "Result<(alloc::vec::Vec<Operand>, Result<SortScratch, alloc::string::String>), alloc::string::String>",
                    "prepare_sort", 1, 2, "Option::<&Fd>::None", none),
    "confine_with_root": (("&[&[u8]]", "Option<&[u8]>"), "Result<(alloc::vec::Vec<Operand>, Option<BuildRoot>), alloc::string::String>",
                          "generator_inputs", 1, 2, none),
    "rooted_pin": (("&Fd", "&[u8]"), opened, "optional_open", 1, 2, "2097152_i32", "11_u64", '"pin build input"'),
    "tree_lookup": (("&Fd", "&[u8]", "i32"), opened, "optional_open", 1, 2, 3, "13_u64", '"open search entry"'),
    "storage::swap": (("&[u8]",), disk, "LockedDisk::open", 1, "false"),
    "storage::image": (("&[u8]",), disk, "LockedDisk::open", 1, "true"),
    "init": ((), unit, "init_for", "Startup::Ordinary"),
    "source": (("&[u8]", "&[&[u8]]"), "Result<Source, alloc::string::String>", "read_source", 1, 2, "67108864_usize", '"grammar exceeds 64 MiB"'),
}

# This call target denotes SandboxSpec::simple applied to a tagged ExtraIo.
profiles = {
    "for_attributes": (("AttrOp",), unit, "Attrs", 1),
    "for_terminal": (("i32", "bool"), unit, "Terminal", 1, 2),
    "for_timeout": (("i32", "i32", "bool", "i32"), unit, "Timeout", 1, 2, 3, 4),
    "for_resolver": (("[i32; 6]",), unit, "Resolver", 1, "false"),
    "for_paths": ((), unit, "Paths"), "for_predicate": ((), unit, "Predicate"),
    "for_volume": (("i32", "u32"), unit, "Volume", 1, 2),
    "for_allocate": (("i32", "u8"), unit, "Allocate", 1, 2),
    "for_disk_write": (("i32",), unit, "DiskWrite", 1),
    "for_priority": ((), unit, "Priority"),
}

# Exact syscall prefix (or incoming result), signed test and success shape.
signed = {
    "redirect": (("i32", "i32"), "()", "dup2(move _1, move _2)", 4, 3, 5),
    "primitives::kill_signal": (("&Sys", "i32", "i32"), "()", "kill(move _2, move _3)", 5, 4, 6),
    "environment::setgid": (("&Sys", "u32"), "()", "setresgid(copy _2, copy _2, move _2)", 4, 3, 5),
    "environment::setuid": (("&Sys", "u32"), "()", "setresuid(copy _2, copy _2, move _2)", 4, 3, 5),
    "files::lseek_whence": (("&Files<'_>", "i32", "i64", "i32"), "i64", "lseek(move _2, move _3, move _4)", 5, 6, 7),
    "transfer::seek": (("i32", "i64", "i32"), "i64", "lseek(move _1, move _2, move _3)", 4, 5, 6),
    "environment::owned": (("i32",), "Redirect", None, 1, 2, 3),
    "opened": (("i32",), "Fd", None, 1, 2, 3),
    "transfer::cv": (("i32",), "i32", None, 1, 2, 3),
}


def check(ok, context):
    if not ok:
        raise ValueError(("unexpected system wrapper", context))


def operands(text, count, op):
    args = []
    for token in text.split(", ") if text else []:
        if token.startswith("const "):
            args.append(token[6:])
        else:
            arg = re.fullmatch(op + r" _(\d+)", token)
            check(arg and 1 <= int(arg[1]) <= count, token)
            args.append(int(arg[1]))
    return args


def lowered(g, n, profile):
    check(len(g) == 2 and g[0] and g[1] == ["return;"], g)
    if not profile:
        call = re.fullmatch(r"_0 = (.+?)\(((?:(?:move|const) .*)?)\) -> \[return: bb1, unwind unreachable\];", g[0][0])
        check(len(g[0]) == 1 and call, g)
        return call[1], operands(call[2], n, "move")
    check(len(g[0]) == 2 and g[0][1] == f"_0 = SandboxSpec::<'_>::simple(move _{n+1}) -> [return: bb1, unwind unreachable];", g)
    variant = re.fullmatch(rf"_{n+1} = ExtraIo::<'_>::(\w+)(?:\((.*)\)| \{{ child: (copy _\d+), monitor: (copy _\d+), group: (copy _\d+), reporter: (copy _\d+) \}})?;", g[0][0])
    check(variant and (variant[1] == "Timeout") == bool(variant[3]), g)
    fields = ", ".join(variant.groups()[2:]) if variant[3] else variant[2]
    return variant[1], operands(fields, n, "copy")


def plan(args, actual):
    def value(v):
        if isinstance(v, str):
            return ".inr " + dumps(v)
        return f".inl {v-1}" if actual else f".inl a{v}"
    return "[" + ", ".join(map(value, args)) + "]"


def dispatch(proof, target, expected, graph, count, profile):
    dest, args = lowered(graph, count, profile)
    names = [f"a{i+1}" for i in range(count)]
    params = f" ({' '.join(names)} : Nat)" if names else ""
    return (f"theorem {proof} {{R : Type}} (call : String → List Value → R){params} :\n"
            f"  invoke call {dumps(dest)} [{', '.join(names)}] {plan(args, True)} = "
            f"call {dumps(target)} {plan(expected, False)} := by rfl\n")


def comparison(g, ty, call, raw, test, err):
    start = int(call is not None)
    if call:
        check(g[0] == [f"_{raw} = {call} -> [return: bb1, unwind unreachable];"], g)
    use = "move" if ty == "()" else "copy"
    width = "i64" if ty == "i64" else "i32"
    cond = re.fullmatch(rf"_{test} = (Lt|Le)\({use} _{raw}, const 0_{width}\);", g[start][0])
    ok = [f"_0 = Result::<{ty}, i32>::Ok(copy _{raw});"]
    if ty == "()":
        ok = ["_0 = const Result::<(), i32>::Ok(());"]
    if ty in ("Redirect", "Fd"):
        ok = (["_5 = Fd(copy _1);", "_4 = Redirect(move _5);"] if ty == "Redirect" else ["_4 = Fd(copy _1);"])
        ok.append(f"_0 = Result::<{ty}, i32>::Ok(move _4);")
    done = f"goto -> bb{start+4};"
    check(cond and g[start][1:] == [f"switchInt(move _{test}) -> [0: bb{start+3}, otherwise: bb{start+1}];"]
          and g[start+1:] == [
            [f"_{err} = errno() -> [return: bb{start+2}, unwind unreachable];"],
            [f"_0 = Result::<{ty}, i32>::Err(move _{err});", done], ok + [done], ["return;"]
          ], g)
    return "(fun n => decide (n " + {"Lt": "<", "Le": "≤"}[cond[1]] + " 0))"


def validate(arch, files, out):
    path, = [f for f in files if f.name.startswith("rustbox_sys-")]
    text = path.read_text()
    source = (here / "sys_calls.lean.in").read_text()
    hits, proofs = {}, []
    contracts = {**forward, **profiles, **signed}
    for pos, sig, body in bodies(text):
        name, _, rest = re.sub(r"<impl at crates/rustbox-sys/src/[^>]+>::", "", sig[3:]).partition("(")
        if name not in contracts or (name == "storage::swap" and "<impl at " not in sig):
            continue
        inputs, ret, *expected = contracts[name]
        params = ", ".join(f"_{i}: {ty}" for i, ty in enumerate(inputs, 1))
        result = f"Result<{ret}, i32>" if name in signed else ret
        check(rest == f"{params}) -> {result} {{", sig)
        graph = instructions(body)
        proof = "sys_" + name.replace("::", "_")
        if name in signed:
            pred = comparison(graph, ret, *expected)
            wrap = {"()": "(fun _ => Output.unit)", "Fd": "Output.fd", "Redirect": "Output.redirect"}.get(ret, "Output.number")
            source += (f"theorem {proof} {{S : Type}} (read : S → Int) (answer : S × Int) :\n"
                       f"  report read {wrap} {pred} answer = contract read {wrap} answer := by\n"
                       "  rcases answer with ⟨s, result⟩\n  simp only [report, contract]\n  grind\n")
        else:
            source += dispatch(proof, expected[0], expected[1:], graph, len(inputs), name in profiles)
        hits[path.name, text.count("\n", 0, pos)+1, sig] = "sys_call", proof
        proofs.append(proof)
        if name == "opened":
            bad = comparison(instructions(body.replace("Lt(", "Le(")), ret, *expected)
            source += (f"theorem rejects_fd_zero : report id Output.fd {bad} (9, 0) ≠ "
                       "contract id Output.fd (9, 0) := by decide\n")
            proofs.append("rejects_fd_zero")
        if name == "for_timeout":
            edited = body.replace("child: copy _1, monitor: copy _2", "child: copy _2, monitor: copy _1")
            dest, args = lowered(instructions(edited), 4, True)
            source += (f"theorem wrong_monitor : invoke (fun _ args => args) {dumps(dest)} [1,2,3,4] {plan(args, True)}"
                       " ≠ [.inl 1, .inl 2, .inl 3, .inl 4] := by decide\n")
            proofs.append("wrong_monitor")
        if name == "transfer::lseek_end":
            dest, args = lowered(instructions(body.replace("const 2_i32", "const 1_i32")), 2, False)
            source += (f"theorem wrong_origin : invoke (fun _ args => args) {dumps(dest)} [1,2] {plan(args, True)}"
                       ' ≠ [.inl 2, .inr "0_i64", .inr "2_i32"] := by decide\n')
            proofs.append("wrong_origin")
    check(len(hits) == len(contracts) and len(set(proofs)) == len(hits)+3, proofs)
    dest = out / (arch + "-sys-calls.lean")
    dest.write_text(source + "".join(f"#print axioms {n}\n" for n in proofs) + "end Checked\n")
    check_lean(dest, proofs)
    print(arch, len(hits), "system wrapper boundaries and three disagreement witnesses")
    return hits
