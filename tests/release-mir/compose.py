"""Specialize release MIR paths, then compose their observations with the focused proofs."""
import csv
import re
import subprocess
from itertools import product
from values import bodies, check_lean, here, instructions
from flow import edges
from graph_group import check_layouts


def read(arch, out):
    # The full run first validates the named graph and call-trace families.
    wanted = {"fileops": "missing target", "sysplatform": "publish dropFile sorted replace update", "startup": "caps initArgs",
              "launch": "exit", "zstddecode": "pushFinish"}
    archive_names = {"metadata", "stage", "publish", "publish::{closure#0}", "publish::{closure#1}", "stage::{closure#0}"}
    indexed = {}
    with (out / (arch+".tsv")).open() as f:
        for r in csv.DictReader(f, delimiter="\t", quoting=csv.QUOTE_NONE):
            key = r["certificate"]
            name = r["signature"][3:].split("(")[0]
            if r["mir"].startswith("rustbox_archive-") and name in archive_names:
                indexed[r["mir"], r["signature"]] = "archive" if name=="publish" else name
            if key in wanted.get(r["family"], "").split():
                indexed[r["mir"], r["signature"]] = key
    result = {}
    for name in sorted({p for p, _ in indexed}):
        path = out/"build"/(arch+"-unknown-linux-musl/release/deps")/name
        for _, sig, body in bodies(path.read_text()):
            if key := indexed.pop((name, sig), None):
                if key in result:
                    raise ValueError(key)
                result[key] = instructions(body)
    if indexed or len(result) != len(archive_names) + sum(len(v.split()) for v in wanted.values()):
        raise ValueError("missing path input")
    return result


# These calls are allowed to return an opaque value. They must return normally
# and preserve the particular observations of the enclosing path. In particular
# stdio setup preserves descriptors >= 3 and PID cleanup preserves restart state.
OPAQUE = {
    "<&str as Into<alloc::string::String>>::into", "<DecompressError as Clone>::clone",
    "<alloc::ffi::CString as Deref>::deref", "<alloc::string::String as Deref>::deref",
    "<alloc::vec::Vec<u8> as Deref>::deref", "<alloc::vec::Vec<u8> as DerefMut>::deref_mut",
    "<core::ops::RangeInclusive<i32> as IntoIterator>::into_iter",
    "<rustbox_sys::primitives::Files<'_> as Deref>::deref",
    "Arguments::<'_>::new::<13, 1>", "Arguments::<'_>::new::<7, 1>", "CStr::as_ptr",
    "Option::<u32>::unwrap_or", "RunningService::close_notify_pipe", "alloc::fmt::format",
    "alloc::slice::<impl [&[u8]]>::concat::<u8>", "alloc::slice::<impl [u8]>::to_vec",
    "alloc::string::String::as_bytes", "alloc::vec::from_elem::<u8>", "cleanup_cgroup",
    "core::fmt::rt::Argument::<'_>::new_display::<alloc::string::String>",
    "core::fmt::rt::Argument::<'_>::new_display::<i32>", "core::ops::RangeInclusive::<i32>::new",
    "core::ptr::const_ptr::<impl *const u8>::cast::<c_void>", "core::slice::<impl [u8]>::as_ptr",
    "failure", "format", "must_use::<alloc::string::String>",
    "remove_file::<&alloc::string::String>", "stream::Reader::descriptor", "unlinkat",
}


def walk(code, facts):
    """Follow concrete switch values. Unknowns may never decide a branch."""
    env, trace, seen = dict(facts), [], set()
    pc = 0
    while pc not in seen:
        seen.add(pc)
        block = code[pc]
        targets = edges(block)
        for op in block:
            term = op.split(" -> [", 1)[0]
            trace.append(term)
            if " = " not in term or term.startswith("// DBG:"):
                continue
            dst, rhs = term.rstrip(";").split(" = ", 1)
            val = None
            if rhs in facts:
                fact = facts[rhs]
                val = fact(env) if callable(fact) else fact
            elif m := re.fullmatch(r"Not\(move (_\d+)\)", rhs):
                if env[m[1]] is None:
                    raise ValueError(term)
                val = not env[m[1]]
            elif m := re.fullmatch(r"core::result::Result::<.+>::(?:map_err::<.+>|is_err)\((?:move|copy) (_\d+)(?:, (?:err|move _\d+))?\)", rhs):
                val = env[m[1]]
            elif m := re.fullmatch(r"core::result::Result::<.+>::and::<\(\)>\(move (_\d+), move (_\d+)\)", rhs):
                if None in (env[m[1]],env[m[2]]):
                    raise ValueError(term)
                val = env[m[1]] or env[m[2]]
            elif m := re.fullmatch(r"core::result::Result::<.+>::and_then::<.+>\(move (_\d+), move _58\)", rhs):
                require(env[m[1]] in (0,1), True)
                val = env[m[1]] or facts["and_then"](env)
            elif ">::from_residual(" in rhs:
                val = 1
            elif m := re.fullmatch(r"<(?:core::result::)?Result<.+> as Try>::branch\(move (_\d+)\)", rhs):
                val = env[m[1]]
            elif m := re.fullmatch(r"(?:move |copy |&)(_[0-9]+)", rhs):
                val = env[m[1]]
            elif m := re.fullmatch(r"const (true|false|\d+)(?:_\w+)?", rhs):
                val = int(m[1]) if m[1].isdigit() else m[1] == "true"
            elif m := re.fullmatch(r"discriminant\((_[0-9]+)\)", rhs):
                val = env[m[1]]
            elif m := re.fullmatch(r"copy (_\d+) as (?:u64|usize) \(IntToInt\)", rhs):
                val = env[m[1]] % 2**64
            elif rhs == "core::num::<impl u64>::saturating_sub(move _10, copy _2)":
                val = max(0, env["_10"]-env["_2"])
            elif re.fullmatch(r"Result::<\(\), alloc::string::String>::(?:Err|Ok)\(.+\)", rhs):
                val = "::Err(" in rhs
            elif m := re.fullmatch(r"(Eq|Ne|Lt|Gt|Sub)\((?:move|copy) (_\d+), (?:const (\d+)_\w+|(?:move|copy) (_\d+))\)", rhs):
                x = env[m[2]]
                y = int(m[3]) if m[3] else env[m[4]]
                if x is None or y is None:
                    raise ValueError(term)
                val = {"Eq": x == y, "Ne": x != y, "Lt": x < y, "Gt": x > y, "Sub": (x-y) % 2**64}[m[1]]
            if val is None and " -> [return:" in op and rhs.partition("(")[0] not in OPAQUE:
                raise ValueError(("unmodeled call", rhs))
            env[dst] = val
        last = block[-1]
        if last == "return;":
            return env, trace
        if m := re.match(r"switchInt\((?:copy|move) (_\d+)\)", last):
            v = env[m[1]]
            if v is None:
                raise ValueError((pc, last))
            choices = dict(zip(map(int, re.findall(r"(\d+): bb", last)), targets))
            pc = choices.get(v, targets[-1])
        else:
            if last.startswith("assert("):
                flag, = re.findall(r"^assert\(move (_\d+),", last)
                if not env[flag]:
                    raise ValueError(last)
            pc, = targets
    raise ValueError(("cycle", pc))


def require(value, expected):
    if value != expected:
        raise ValueError((value, expected))


def destination(code):
    # Two operands, no -t. The first stat reports an error. Track which
    # operand is read, passed to stat and returned, including the -T path.
    indices = []
    for no_target in (False, True):
        env, trace = walk(code["missing"], {
            "_2": 0, "_3": no_target, "core::slice::<impl [&[u8]]>::is_empty(copy _1)": False,
            "PtrMetadata(copy _1)": 2, "Files::<'_>::stat(move _47, copy _43, const true)": 1})
        indices.append(env["_44"])
        require([s for s in trace if "(*_1)[" in s], ["_43 = copy (*_1)[_44];"])
        require(env["_48"], False)
        tail = ("_68", "_67", "const false") if no_target else ("_77", "_76", "move _48")
        buf, pair, flag = tail
        require([s for s in trace if "to_vec(" in s or s.startswith((pair+" =", "_0 ="))],
                [buf+" = alloc::slice::<impl [u8]>::to_vec(move _43)",
                 f"{pair} = ({flag}, move {buf});",
                 f"_0 = core::result::Result::<(bool, alloc::vec::Vec<u8>), ()>::Ok(move {pair});"])
        _, path = walk(code["target"], {"_3": env["_48"], "_2": "dst"})
        require(path[1:], ["_0 = alloc::slice::<impl [u8]>::to_vec(move _2)", "return;"])

    return indices


def finish(code, error, tag, empty):
    _, trace = walk(code, {
        "discriminant(((*_1).7: core::option::Option<zrip_core::DecompressError>))": error,
        "discriminant(((*_1).1: push::Unit))": tag, "Vec::<u8>::is_empty(move _8)": empty})
    if any("::is_empty(" in s for s in trace):
        require("_8 = &((*_1).2: alloc::vec::Vec<u8>);" in trace, True)
    prefix = "_0 = Result::<(), DecompressError>::"
    value, = [s[len(prefix):] for s in trace if s.startswith(prefix)]
    if value == "Err(move _4);":
        require("_4 = <DecompressError as Clone>::clone(move _3)" in trace, True)
        return ".saved"
    if value == "Err(move _9);":
        require("_9 = InputExhausted;" in trace, True)
        return ".short"
    require(value, "Ok(const ());")
    return ".ok"


def restart(code, stopped, once, status):
    # Both status branches partition i32 at zero only.
    for b in code:
        if b[-1].startswith("switchInt(copy _2)"):
            require(re.findall(r"(\d+): bb", b[-1]), ["0"])
    pending = "((*_1).23: service::PendingAction)"
    env, trace = walk(code, {"_2": status, "discriminant("+pending+")": 1,
        "copy (((*_1).0: rustbox_init_core::ServiceConfig).3: bool)": once,
        "copy ((*_1).22: bool)": stopped})
    pid = "((*_1).13: core::option::Option<u32>)"
    require([s for s in trace if s.startswith(pid)], [pid+" = const Option::<u32>::None;"])
    state, = [s for s in trace if s.startswith("((*_1).14: service::ServiceState) = ")]
    writes = [s for s in trace if s.startswith(pending+" = ")]
    if writes:
        require(writes, [pending+" = const PendingAction::None;"])
    return (env["_0"], "ServiceState::Starting" in state, not writes)


def startup(code, profile):
    # First failing guard, or all pass. Only equality of IDs matters here.
    guards = ["getauxval(const 23_u64)", "getresuid(move _8, move _9, move _10)",
              "Ne(move _12, move _13)", "Ne(move _15, move _16)",
              "getresgid(move _18, move _19, move _20)", "Ne(move _22, move _23)",
              "Ne(move _25, move _26)",
              "prctl(const 38_i32, const 1_i32, const 0_i32, const 0_i32, const 0_i32)"]
    _, caps = walk(code["caps"], {"_1": profile})
    require(caps[-4:], ["_0 = Result::<(), alloc::string::String>::Ok(const ());",
                        "goto -> bb40;", "goto -> bb41;", "return;"])
    require([s for s in caps if "syscall(" in s], [])
    paths = []
    for failed in range(len(guards)+1):
        facts = {g: int(i == failed) for i,g in enumerate(guards)}
        _, path = walk(code["initArgs"], {**facts, "_1": profile, "limit_caps(copy _1)": 0, "reserve_stdio()": True})
        require([s.split(" = ")[1].rstrip(";") for s in path if " = " in s
                 and s.split(" = ")[1].rstrip(";") in facts], guards[:failed+1])
        calls = [s for s in path if re.search(r" = (close_extra_fds|limit_resources|limit_caps|reserve_stdio)\(", s)]
        paths.append((any("close_extra_fds(" in s for s in calls),
                      any("limit_resources(" in s for s in calls), any("reserve_stdio(" in s for s in calls)))
        if failed < len(guards):
            require(calls, [])
            require(any(s.startswith("_0 = Result::<(), alloc::string::String>::Err(") for s in path), True)
        else:
            require([s for s in calls if "limit_caps(" in s], ["_36 = limit_caps(copy _1)"])
    return paths


def publication(arch, code, failures):
    # First seven outcomes through the caller, eighth through publish.
    ops = ["rewrite::output_name(move _1)", "path(move _52)",
           "rewrite::locked_dir(const -100_i32, move _12, move _2)",
           "rewrite::prepare_output(move _27, move _28)",
           "<impl FnOnce(&Fd, i32) -> Result<(), String> as FnOnce<(&Fd, i32)>>::call_once(move _33, move _34)",
           "fchmod(move _40, move _41)", "rewrite::close_output(move _47)",
           "Temporary::<'_>::publish(move _50, move _51)"]
    facts = dict(zip(ops, failures))
    env, path = walk(code["sorted"], {**facts, "_1": "output", "_2": "lock", "_3": "writer"})
    effects = [op.split(" = ", 1)[1] for op in path if " = " in op and op.split(" = ", 1)[1] in facts]
    require(effects, ops[:next((i+1 for i,v in enumerate(failures) if v), 8)])
    if len(effects) < 8:
        require(any(s.startswith("_0 = ") and ("::Err(" in s or "::from_residual(" in s) for s in path), True)
        published = ok = False
    else:
        # Track the two directory FDs, input and output pointers through renameat.
        require([s for s in path if s.startswith(("_50 =", "_51 ="))], ["_50 = &mut _24;", "_51 = &_4;"])
        number = {"aarch64":38, "x86_64":264}[arch]
        call = f"syscall(const {number}_i64, move _4, move _5, move _8, move _9)"
        pub, steps = walk(code["publish"], {call: failures[-1],
            "((*_1).2: bool)": False, "_2": "target"})
        require(steps.count("_3 = "+call), 1)
        require([s for s in steps if s.startswith(("_12 =", "_13 =", "_4 =", "_7 =", "_6 =", "_5 =", "_8 =", "_10 =", "_9 ="))], [
            "_12 = no_retag copy ((*_1).0: &Fd);", "_4 = copy ((*_12).0: i32);",
            "_7 = &((*_1).1: alloc::ffi::CString);", "_6 = <alloc::ffi::CString as Deref>::deref(move _7)",
            "_5 = CStr::as_ptr(move _6)", "_13 = no_retag copy ((*_1).0: &Fd);",
            "_8 = copy ((*_13).0: i32);", "_10 = <alloc::ffi::CString as Deref>::deref(move _2)",
            "_9 = CStr::as_ptr(move _10)"])
        published = pub["((*_1).2: bool)"]
        ok = "_0 = Result::<(), alloc::string::String>::Ok(const ());" in steps
        require(env["_0"], not ok)
    drops = path.count("drop(_24)")
    require(drops, int(len(effects) >= 5))
    cleanup = False
    if drops:
        _, release = walk(code["dropFile"], {"copy ((*_1).2: bool)": published})
        cleanup = "_3 = unlinkat(move _4, move _5, const 0_i32)" in release
        if cleanup:
            require(release[2:7], ["_8 = no_retag copy ((*_1).0: &Fd);", "_4 = copy ((*_8).0: i32);",
                                  "_7 = &((*_1).1: alloc::ffi::CString);",
                                  "_6 = <alloc::ffi::CString as Deref>::deref(move _7)", "_5 = CStr::as_ptr(move _6)"])
    return (len(effects) == 8, ok, cleanup)


def archive(code, failed, replace, timestamp):
    # Valid ordinary output, stat returned ENOENT, first temporary acquired.
    # Return values use Result discriminants (zero is success).
    write, close, time, mode, rename = failed
    operations = []
    fs = "rustbox_sys::primitives::Files::<'_>::"
    def effect(name, status):
        def run(env):
            operations.append(name)
            return status
        return run
    def metadata(env):
        return walk(code["metadata"], {
            "_4": timestamp,
            fs+"utimensat_path(copy _1, const core::option::Option::<i32>::None, move _10, move _11, const true)":
                effect("time", time),
            fs+"chmod_path(move _1, move _2, move _17)": effect("mode", mode)})[0]["_0"]
    def finish(env):
        return walk(code["publish::{closure#1}"], {
            "<impl FnOnce(i32, &[u8]) -> Result as FnOnce<(i32, &[u8])>>::call_once(move _5, move _6)":
                effect("write", write),
            "primitives::transfer::<impl rustbox_sys::primitives::Sys>::close_fd(move _11, move _2)":
                effect("close", close),
            "metadata(move _16, move _3, move _14, move _15)": metadata})[0]["_0"]
    def commit(env):
        result, _ = walk(code["stage::{closure#0}"], {
            "copy (*_10)": replace, fs+"rename_noreplace(move _7, move _4, move _9, move _5)":
                effect("rename", rename)})
        require(result["_5"], not replace)
        return result["_0"]
    def create(env):
        return walk(code["publish::{closure#0}"], {
            fs+"open_create_mode(move _3, move _2, const 384_u32, const false, const true)": effect("create", 0)
        })[0]["_0"]
    stage, path = walk(code["stage"], {
        "_1": "fs", "_2": "dst", "_3": replace, "_4": "create", "_5": "finish",
        "core::slice::<impl [u8]>::is_empty(copy _2)": False,
        "core::slice::<impl [u8]>::ends_with(copy _2, move _8)": False,
        "core::slice::<impl [u8]>::ends_with(copy _2, move _10)": False,
        fs+"stat(copy _1, copy _2, const false)": 1, "copy ((_12 as Err).0: i32)": 2,
        "<core::ops::RangeInclusive<i32> as Iterator>::next(move _26)": 1,
        "<impl Fn(&[u8]) -> core::result::Result<T, i32> as Fn<(&[u8],)>>::call(move _43, move _44)": create,
        "<impl FnOnce(T, &[u8]) -> Result as FnOnce<(T, &[u8])>>::call_once(move _54, move _55)": finish,
        "and_then": commit, fs+"unlink(move _1, move _64)": effect("unlink", 0)})
    require(operations[:3], ["create", "write", "close"])
    require([s for s in path if s.endswith("= &_29;")],
            [f"_{i} = &_29;" for i in ([46,57,59,65] if "unlink" in operations else [46,57,59])])
    require(any(s.endswith("{ fs: copy _1, tmp: copy _59, dst: copy _2, replace: copy _60 };")
                for s in path), True)
    require(operations.count("time"), int(timestamp and not write and not close))
    require(operations.count("mode"), int(not (write or close or (timestamp and time))))
    require(stage["_0"] in (0,1), True)
    return ("rename" in operations, not stage["_0"], "unlink" in operations)


def disk(code, size, prior, fits, write, sync, after):
    # Read classes are error, short, different bytes, accepted bytes.
    # Write classes are error, short and complete. Keep each call distinct.
    events = []
    def update(_):
        result, steps = walk(code["update"], {
            "_2": 512, "PtrMetadata(copy _3)": size,
            "LockedDisk::size(move _1)": 512 + size - int(not fits),
            "pwrite(copy _4, move _13, copy _8, move _15)": (-1, size-1, size)[write],
            "fsync(move _4)": sync})
        events.extend(s for s in steps if " = pwrite(" in s or " = fsync(" in s)
        return result["_0"]
    test, = [s.split(" = ",1)[1].split(" -> [")[0] for b in code["replace"] for s in b
             if "Option::<&[u8]>::map_or_else::<bool," in s]
    result, steps = walk(code["replace"], {
        "_1": "disk", "_2": 512, "_3": None, "_4": "bytes",
        "core::slice::<impl [u8]>::is_empty(copy _4)": False, "PtrMetadata(copy _4)": size,
        "LockedDisk::read_at(copy _1, copy _2, move _13)": prior == 0,
        "copy ((_11 as Continue).0: usize)": size - int(prior == 1), test: prior == 2,
        "LockedDisk::update(copy _1, copy _2, copy _4)": update,
        "LockedDisk::read_at(move _1, move _2, move _31)": after == 0,
        "copy ((_29 as Continue).0: usize)": size - int(after == 1),
        "<alloc::vec::Vec<u8> as PartialEq<&[u8]>>::ne(move _37, move _38)": after == 2})
    require(result["_0"] in (0,1), True)
    back = sum(" = LockedDisk::read_at(" in s for s in steps) == 2
    return (any("pwrite(" in s for s in events), any("fsync(" in s for s in events), back, not result["_0"])


def projections(arch, code):
    # Tabulate finite discriminants. Each row is the result of a MIR walk.
    # Collapse later failures only after checking all 256 combinations.
    plans = {}
    for failures in product((False, True), repeat=8):
        first = failures.index(True) if any(failures) else 8
        row = publication(arch, code, failures)
        require(plans.setdefault(first, row), row)
    wrapper = code["archive"]
    require(len(wrapper), 2)
    require(wrapper[1], ["return;"])
    require(wrapper[0][-1].startswith("_0 = stage::<i32, "), True)
    require(wrapper[0][-1].endswith(">(move _1, move _2, move _3, move _7, move _8) -> [return: bb1, unwind unreachable];"), True)
    require(wrapper[0][3].endswith("{ body: move _6, fs: copy _1, mode: copy _9, time: copy _10 };"), True)
    staged = {}
    for flags in product((False, True), repeat=7):
        replace, timestamp, *failures = flags
        row = archive(code, failures, replace, timestamp)
        failures[2] &= timestamp
        first = failures.index(True) if any(failures) else 5
        require(staged.setdefault(first, row), row)
    updates = {}
    for size, before, fits, written, sync, after in product((512,16384), range(4), range(2), range(3), range(2), range(4)):
        row = disk(code, size, before, fits, written, sync, after)
        flags = [before == 3, fits, written == 2, not sync, after == 3]
        first = flags.index(False) if False in flags else 5
        require(updates.setdefault(first, row), row)
    dest = destination(code)
    launches = [startup(code, profile) for profile in (2, 12)]
    exits = [restart(code["exit"], *x) for x in product((False, True), repeat=3)]
    ends = [finish(code["pushFinish"], *x) for x in product(range(2), range(11), range(2))]
    def table(name, rows, typ="Flags"):
        data = ", ".join(str(row).lower() for row in rows)
        return f"def {name} : List {typ} := [{data}]\n"
    return (table("destinations", dest, "Nat") + table("startup", sum(launches, [])) +
            table("exits", exits) + table("finishes", ends, "EndResult") +
            table("plans", [plans[i] for i in range(9)]) +
            table("staged", [staged[i] for i in range(6)]) +
            table("updates", [updates[i] for i in range(6)], "(Bool × Flags)"))


def validate(arch, out):
    check_layouts(arch, out, ("rustbox_sys",), {
        "Startup": "Ordinary InheritCpu Execute Ownership Signal DeviceNode Module ChangeRoot BootRoot "
                   "SwitchUser Hostname Mount Niceness Priority KernelLog Network FileCaps Dhcp Clock Transfer"})
    check_layouts(arch, out, ("rust_init",), {"service::PendingAction": "None Restart RecheckConditions Remove Replace1"})
    code = read(arch, out)
    data = projections(arch, code)
    template = (here/"Compose.lean.in").read_text()
    names = re.findall(r"^theorem (\w+)", template, re.M)
    require(len(names), 14)
    proof = out/(arch+"-compose.lean")
    proof.write_text((out/(arch+".lean")).read_text() + "\n" +
                     template.replace("-- PROJECTIONS", data) +
                     "".join("#print axioms "+n+"\n" for n in names)+"end Checked\n")
    check_lean(proof, names)
    print(arch, len(names), "composition theorems checked")
    regression(arch, out, proof, data, code)


def regression(arch, out, proof, data, code):
    # A late writer must not overwrite the winner of an exclusive commit.
    # Flip the actual flag passed by the closure, keeping the rename outcome
    # constant. The event trace alone cannot distinguish this mutation.
    key = "stage::{closure#0}"
    block = code[key][1]
    i = block.index("_5 = Not(move _6);")
    original = block[i]
    try:
        block[i] = "_5 = move _6;"
        archive(code,[False]*5,False,False)
    except ValueError as error:
        require(error.args,((False,True),))
    else:
        raise ValueError("accepted replacement during exclusive publication")
    finally:
        block[i] = original
    print(arch, "inverted archive replacement flag rejected")
    # Mutate after graph matching to exercise the path reader independently.
    for key, old, new in (
        ("missing", "Sub(copy _30, const 1_usize)", "Sub(copy _30, const 2_usize)"),
        ("initArgs", "goto -> bb48;", "goto -> bb21;"),
        ("exit", "((*_1).14: service::ServiceState) = const ServiceState::Starting;",
                 "((*_1).14: service::ServiceState) = const ServiceState::Stopped;"),
        ("pushFinish", "Eq(copy _6, const 0_isize)", "Eq(copy _6, const 1_isize)"),
        ("dropFile", "[0: bb2, otherwise: bb1]", "[0: bb1, otherwise: bb1]"),
        ("stage", "[0: bb52, otherwise: bb49]", "[0: bb52, otherwise: bb52]"),
        ("replace", "[0: bb38, otherwise: bb35]", "[0: bb35, otherwise: bb35]")):
        block, i = next((b, i) for b in code[key] for i, op in enumerate(b) if old in op)
        block[i] = block[i].replace(old, new)
    text = proof.read_text().replace(data, projections(arch, code))
    bad = out/(arch+"-compose-negative.lean")
    bad.write_text(text)
    r = subprocess.run(["lean", "-j2", str(bad)], capture_output=True, text=True, timeout=120)
    bad.with_suffix(".log").write_text(r.stdout+r.stderr)
    expected = {"operand", "wrapperPaths", "restartPaths", "decoderEnd", "sortPaths", "archivePaths", "updatePaths"}
    failures = set()
    for line in re.findall(r"\.lean:(\d+):\d+: error: Tactic `(?:rfl|decide)`", r.stdout):
        failures.add(re.findall(r"^theorem (\w+)", "\n".join(text.splitlines()[:int(line)]), re.M)[-1])
    require((r.returncode, r.stderr, failures), (1, "", expected | {"incompleteFrame"}))
    print(arch, len(expected), "changed paths rejected")
