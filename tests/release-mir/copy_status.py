"""Execute error propagation in the two-operand release copy loops."""
import operator
import re
import subprocess
from itertools import product
from compose import require
from flow import edges
from graph_group import check_layouts
from values import bodies, check_lean, here, instructions

TOOLS = ("cp", "mv", "install")
MAP = dict(zip(TOOLS, ("cp::{closure#1}", "mv::{closure#0}", "install::{closure#7}")))
ROLLBACK = "copy_one::{closure#2}"
NONE = (0, None)
SOURCE, DEST, STAGE = "src", "dst", "temporary"
PURE = {
    "len": len, "PtrMetadata": len, "from": int, "iter": iter, "into_iter": iter,
    "zip": zip, "enumerate": enumerate, "Eq": operator.eq, "eq": operator.eq, "Ne": operator.ne,
    "ne": operator.ne, "BitAnd": operator.and_, "Add": operator.add, "Sub": operator.sub,
    "Not": lambda x: not x if type(x) is bool else x ^ 0xffff_ffff,
    "Some": lambda x: (1, x), "then_some": lambda test, x: (1, x) if test else NONE,
    "ok": lambda x: NONE if x[0] else (1, x[1]), "is_empty": lambda x: len(x) == 0,
    "is_none": lambda x: not x[0], "is_some": operator.itemgetter(0), "is_err": operator.itemgetter(0),
}


def callee(path):
    # Shared graph checks pin the full receiver types and promoted constants.
    # Keep the platform calls separate even if another type has a namesake.
    fn = re.sub(r"::<.*>$", "", path.split(">::")[-1]).split("::")[-1]
    if fn in ("stat", "lstat_kind", "open_create_mode", "rename_noreplace", "prepare", "open_file_read"):
        require(path, "Files::<'_>::"+fn)
    elif fn in ("fstat_fd", "close_fd"):
        require(path, "primitives::transfer::<impl rustbox_sys::primitives::Sys>::"+fn)
    elif path != fn and not path.startswith(("<", "core::", "alloc::", "FxSet::", "FxMap::")):
        raise ValueError(path)
    return fn


def read(arch, out):
    check_layouts(arch, out, ("rustbox_primitives",), {
        "ports::copy_common::UpdateMode": "All None NoneFail Older",
        "ports::copy_common::DerefMode": "CliArgs Always Never",
        "ports::copy_common::CopyRegParams": "named data_copy_required open_mode sparse reflink "
            "unlink_after_fail move_mode open_dangling_dest_symlink verbose debug expected_src_dev_ino",
        "ports::cp::CpOpts": "named recursive deref copy_contents copy_as_regular preserve_mode "
            "explicit_no_preserve_mode preserve_ownership preserve_timestamps preserve_links preserve_xattr "
            "require_preserve require_preserve_xattr hard_link symbolic_link force interactive update verbose "
            "debug parents keep_dir_symlink open_dangling_dest_symlink sparse reflink strip_slashes remove_dest "
            "one_fs attributes_only backup_type backup_suffix umask"})
    wanted = {*TOOLS, *MAP.values(), ROLLBACK, "copy_one", "copy_reg_stream", "copy_reg_bytes"}
    graph, bindings = {}, {}
    deps = out/"build"/(arch+"-unknown-linux-musl")/"release/deps"
    for p in deps.glob("rustbox_primitives-*.mir"):
        for _, sig, body in bodies(p.read_text()):
            k = sig[3:].split("(")[0].replace("::run", "")
            if k in wanted:
                require(k in graph, False)
                graph[k] = instructions(body)
                if k in MAP.values() or k == ROLLBACK:
                    bindings[k], = re.findall(r"{closure@[^}]+}", sig)
    require(set(graph), wanted)
    return graph, bindings


def observe(graph, bindings, arch, tool, fail, lookup, errno, no_target, slash):
    # Start immediately at check_missing_operands, with the parsed pair and
    # ordinary options. Only the tag and payload of Option and Result matter.
    # References use the same value as the referent. Diagnostics and drops
    # must return normally, without changing control inputs or file state.
    events = []
    stat = [1, 2] + [0]*18
    stat[2 if arch == "aarch64" else 3] = 0o100644
    operands = [SOURCE, DEST]
    opts = [False]*31
    opts[1], opts[3], opts[16] = (1, None), True, (0, None)  # Always, copy_as_regular, All
    opts[28] = "none"

    def run(name, args=()):
        code = graph[name]
        v = {"_"+str(i): x for i, x in enumerate(args, 1)}
        pc = 0
        if name in TOOLS:
            pc, = [i for i, b in enumerate(code) if " = check_missing_operands(" in b[-1]]
            v.update(_1=tool, _12="sys", _13="locale", _16=[None, operands])
            v.update({"cp": dict(_142=operands, _24=NONE, _25=no_target, _27=opts),
                      "mv": dict(_98=operands, _30=NONE, _31=no_target, _29=False, _25=False,
                                 _27=NONE, _88="none", _89="", _33=False),
                      "install": dict(_269=operands, _42=no_target, _41=NONE, _34=False,
                                      _164="", _176=[], _177=True)}[name])

        def value(x):
            x = re.sub(r"^(?:no_retag )?(?:copy |move |&(?:mut )?|const )", "", x)
            if x in v:
                return v[x]
            if m := re.fullmatch(r"(\d+)_[iu]\w+", x):
                return int(m[1])
            if x in ("true", "false"):
                return x == "true"
            if m := re.fullmatch(r"\(\*(_\d+)\)", x):
                return v[m[1]]
            if m := re.fullmatch(r"\((.+) as (Ok|Some|Err)\)", x):
                tag, data = value(m[1])
                require(tag, int(m[2] != "Ok"))
                return [data]
            if m := re.fullmatch(r"\((.+)\.(\d+): .+\)", x):
                return value(m[1])[int(m[2])]
            if x.startswith("core::option::Option::<") and x.endswith("::None"):
                return NONE
            if x.startswith(('b"', 'SparseMode::', 'ReflinkMode::', 'copy_common::DerefMode::')):
                return x
            if x.startswith(("RangeTo::<", "CopyRegParams {", "{closure@", "SameFileOpts {")):
                return [value(a.split(": ", 1)[1]) for a in x.split(" { ", 1)[1][:-2].split(", ")]
            if x.startswith("(") and x.endswith(")"):
                return [value(t) for t in x[1:-1].split(", ")]
            if x.startswith("core::result::Result::<CopyRegResult, ()>::Err("):
                return (1, None)
            if x.startswith("ports::cp::copy_one::promoted[") and x.endswith(("[12]", "[19]")):
                return "none"  # Checked in FileOpsConstants
            if x in ("ports::cp::copy_one::promoted[11]", "ports::copy_common::copy_reg_stream::promoted[10]"):
                return (0, "symlink")
            if x.startswith("core::mem::drop::<"):
                return "drop"
            if m := re.fullmatch(r"discriminant\((.+)\)", x):
                return value(m[1])[0]
            m = re.fullmatch(r"(.+)\((.*)\)", x)
            if not m:
                raise ValueError(x)
            fn = callee(m[1])
            a = [value(t) for t in m[2].split(", ")] if m[2] else []
            if fn in PURE:
                return PURE[fn](*a)
            if fn in ("copy_one", "copy_reg_stream", "copy_reg_bytes"):
                if fn == "copy_reg_bytes":
                    require(a[:3], [SOURCE, stat, STAGE])
                else:
                    require(a[:2], [SOURCE, STAGE] if tool == "install" else operands)
                return run(fn, a)
            if fn == "check_missing_operands":
                require(a[:3], [operands, NONE, no_target])
                return (1, None) if fail == 0 else (0, [False, DEST])
            if fn == "target_path_for":
                require(a, [SOURCE, DEST, False, False])
                return a[1]
            if fn in ("prepare", "prepare_staged"):
                require(fn, "prepare" if tool == "cp" else "prepare_staged")
                require(a[:3], ["sys", [SOURCE], [DEST]])
                require(a[4:], [False, NONE])
                events.append("prepare")
                return (int(fail == 1), None if tool == "cp" else [STAGE])
            if fn == "stat":
                require(a[0], "sys")
                require(a[2], tool != "mv" if a[1] == SOURCE else tool == "cp")
                events.append(a[1])
                if a[1] == DEST:
                    return (1, lookup)
                require(a[1], SOURCE)
                return (1, errno) if fail == 2 else (0, stat)
            if fn == "lstat_kind":
                require(a, ["sys", DEST])
                events.append("kind")
                return (1, lookup)
            if fn == "open_file_read":
                require(a, ["sys", SOURCE])
                events.append("read")
                return (0, 9)
            if fn == "fstat_fd":
                require(a, ["sys", 9])
                events.append("fstat")
                return (0, stat)
            if fn == "open_create_mode":
                require(a, ["sys", STAGE if tool == "install" else DEST, 0o644 if tool == "cp" else 0o600, False, True])
                events.append("stage" if tool == "install" else "create")
                return (1, errno)
            if fn == "rename_noreplace":
                require(a, ["sys", SOURCE, DEST, False])
                events.append("rename")
                return (1, errno)
            if fn == "close_fd":
                require(a, ["sys", 9])
                events.append("close")
                return (0, None)
            if fn in ("emit_stderr", "emit_pair_err", "emit_path_err"):
                events.append("diagnostic")
                return
            if fn in ("deref", "deref_mut", "as_bytes", "as_slice", "as_deref", "clone",
                      "to_vec", "strip_trailing_slashes_slice", "collect"):
                if fn == "strip_trailing_slashes_slice":
                    require(a, [SOURCE])
                return a[0]
            if fn in ("new", "default"):
                return []
            if fn == "call":
                require(bindings[ROLLBACK] in m[1], True)
                return run(ROLLBACK, [a[0], *a[1]])
            if fn == "map":
                if a[1] == "drop":
                    require(a[0], (1, None))
                    return a[0]
                require(bindings[MAP[tool]] in m[1], True)
                return [run(MAP[tool], [a[1], s]) for s in a[0]]
            if fn == "next":
                return next(((1, t) for t in a[0]), NONE)
            if fn == "index":
                require(a[1], [1])
                return a[0][:1]
            if fn == "ends_with":
                require(a, [STAGE if tool == "install" else DEST, 'b"/" as &[u8] (PointerCoercion(Unsize, Implicit))'])
                return slash and tool != "install"
            raise ValueError((name, pc, fn, x))

        for _ in range(len(code)+3):
            block = code[pc]
            targets = edges(block)
            for op in block:
                if op == "return;":
                    return v.get("_0")
                if op.startswith(("// DBG:", "goto ", "drop(")):
                    continue
                if m := re.match(r"switchInt\((.+)\) ->", op):
                    keys = map(int, re.findall(r"(\d+): bb", op))
                    pc = dict(zip(keys, targets)).get(value(m[1]), targets[-1])
                    break
                dst, rhs = op.split(" -> [return:", 1)[0].rstrip(";").split(" = ",1)
                v[dst] = value(rhs)
            else:
                pc, = targets
        raise ValueError(("cycle", name))
    return run(tool), events


# Representative Linux errors. EXDEV takes mv through a separate fallback.
ERRORS = (1, 2, 5, 13, 17, 20, 21, 22, 26, 28, 30, 31, 38, 39, 40, 122)


def rows(graph, bindings, arch):
    result = []
    for tool in TOOLS:
        for scenario in range(5):
            seen = set()
            errors = ERRORS if scenario >= 2 else (2,)
            for errno, no_target, slash in product(errors, (False, True), (False, True)):
                rc, events = observe(graph, bindings, arch, tool, scenario, 2 if scenario == 4 else 20,
                                     errno, no_target, slash)
                # EEXIST probes the entry again before failing. Check that
                # extra read before grouping by the first failure site.
                if "create" in events and errno == 17:
                    require(events.pop(events.index("create")+1), "kind")
                seen.add((rc, tuple(events)))
            (rc, events), = seen
            result.append(f"({rc}, [{', '.join('.'+e for e in events)}])")
    return "def copyRows : List (Nat × List FileCall) := [\n  "+",\n  ".join(result)+"]"


def validate(arch, out):
    graph, bindings = read(arch, out)
    parent = (out/(arch+"-compose.lean")).read_text()
    template = (here/"CopyStatus.lean.in").read_text()
    names = re.findall(r"^theorem (\w+)", template, re.M)
    require(len(names), 4)
    body = parent + "\n" + template + "".join("#print axioms "+n+"\n" for n in names) + "end Checked\n"
    proof = out/(arch+"-copy-status.lean")
    proof.write_text(body.replace("-- ROWS", rows(graph, bindings, arch)))
    check_lean(proof, re.findall(r"^#print axioms (\w+)$", body, re.M))
    print(arch, "600 copy inputs, 15 traces and four proofs checked")

    # Change the failure accumulator on cp's copy_one rejection, and
    # bypass the source-descriptor close on failed creation. These affect
    # independent observables, so each proof must fail by computation.
    require(graph["cp"][313][0], "_243 = const false;")
    graph["cp"][313][0] = "_243 = const true;"
    require("::close_fd(" in graph["copy_reg_stream"][110][-1], True)
    graph["copy_reg_stream"][110] = ["goto -> bb111;"]
    bad = out/(arch+"-copy-status-negative.lean")
    text = body.replace("-- ROWS", rows(graph, bindings, arch))
    bad.write_text(text)
    r = subprocess.run(["lean", "-j2", str(bad)], capture_output=True, text=True, timeout=120)
    bad.with_suffix(".log").write_text(r.stdout+r.stderr)
    failures = set()
    for line in re.findall(r"\.lean:(\d+):\d+: error: Tactic `decide`", r.stdout):
        failures.add(re.findall(r"^theorem (\w+)", "\n".join(text.splitlines()[:int(line)]), re.M)[-1])
    require((r.returncode, r.stderr, failures), (1, "", {"copyReturn", "copyCalls"}))
    print(arch, "changed copy result and missing close rejected")
