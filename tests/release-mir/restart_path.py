"""Continue the release restart proof through queue draining and start results."""
from itertools import product
import re
import subprocess

from abi import capture, graph
from compose import require, walk
from flow import edges
from values import bodies, check_lean, here, instructions


def queue(body, predicate, project, constant):
    # Match the captures as well as the receiver and argument of each adapter.
    f, = re.findall(r"\{closure@[^}]+\}", predicate[0])
    g, = re.findall(r"\{closure@[^}]+\}", project[0])
    require(graph(project[1]), "_0 = copy (_2.0: supervisor::ServiceId); return;")
    require(capture("""_7 = no_retag copy ((*_2).2: &service::RunningService); _8 = no_retag copy ((*_1).0: &rustbox_init_abi::time::Instant); _6 = copy (*_8); _5 = RunningService::retry_in_ms(move _7, move _6) =>
_4 = &_5; _0 = <Option<u64> as PartialEq>::eq(move _4, const supervisor::Supervisor::process_pending_restarts::{closure#0}::promoted[0]) =>
return;""", graph(predicate[1]).removeprefix("// DBG: _3 = &((*_2).2: &service::RunningService); ")), {})
    match = capture("_1 = Option::<u64>::Some(const @due@_u64); _0 = &_1; return;", graph(constant))
    code = instructions(body)
    for i, terms in enumerate((
        "_2 = Instant::now()",
        "_7 = &(*_1); _6 = Supervisor::iter_sorted(move _7)",
        "_9 = &_2; _8 = "+f+" { now: copy _9 }; _5 = <.* as Iterator>::filter::<"+f+">(move _6, move _8)",
        "_4 = <.* as Iterator>::map::<ServiceId, "+g+">(move _5, const ZeroSized: "+g+")",
        "_3 = <.* as Iterator>::collect::<alloc::vec::Vec<ServiceId>>(move _4)",
        "_10 = <alloc::vec::Vec<ServiceId> as IntoIterator>::into_iter(move _3)",
    )):
        pattern = "[^;]+".join(map(re.escape, terms.split(".*")))
        require(bool(re.fullmatch(pattern, " ".join(code[i]).split(" -> [")[0])), True)
        require(edges(code[i]), [i+1])
    require(code[6], ["_11 = move _10;", "goto -> bb7;"])
    require(code[7], ["_13 = &mut _11;", "_12 = <alloc::vec::IntoIter<ServiceId> as Iterator>::next(move _13) -> [return: bb8, unwind unreachable];"])
    require(code[8], ["_14 = discriminant(_12);", "switchInt(move _14) -> [0: bb11, 1: bb10, otherwise: bb9];"])
    require(code[10], ["_15 = copy ((_12 as Some).0: supervisor::ServiceId);", "_16 = Supervisor::launch_by_id(copy _1, copy _15) -> [return: bb12, unwind unreachable];"])
    require(code[11], ["drop(_11) -> [return: bb26, unwind unreachable];"])
    require(code[26], ["return;"])
    require(len(code[12]), 2)
    require(code[12][0], "_17 = discriminant(_16);")
    switch = re.fullmatch(r"switchInt\(move _17\) -> \[1: bb(\d+), 0: bb(\d+), otherwise: bb9\];", code[12][1])

    def continues(pc, failed):
        seen, calls = set(), []
        while pc not in (7, 11):
            if pc in seen or not 13 <= pc <= 25:
                raise ValueError(("unexpected launch continuation", pc))
            seen.add(pc)
            for s in code[pc]:
                if re.search(r"\b_11\b|Supervisor::", s):
                    raise ValueError(("queue or supervisor reused during logging", s))
                if " = logging::log(" in s:
                    calls.append(s)
            pc, = edges(code[pc])
        require(calls, ["_19 = logging::log(move _20) -> [return: bb21, unwind unreachable];"] if failed else [])
        return pc == 7

    return int(match["due"]), continues(int(switch[2]), False), continues(int(switch[1]), True)


def launch(code, manual, socket, failed, pid, notify, register, logger, unregister, gate=3):
    # gate enumerates absent slot, blocked, active conflict and admitted.
    # Service identity, conditions and socket configuration remain stable.
    # Logging, registration, credential and lookup helpers return normally.
    def rhs(i):
        return code[i][-1].split(" = ", 1)[1].split(" -> [", 1)[0]

    # These call blocks have already matched the initevents release graph.
    # Only unobserved return values may use this summary.
    opaque = (0, 1, 2, 6, 10, 13, 14, 21, 29, 30, 31, 33, 34, 40, 43, 53, 54, 55, 58,
              62, 63, 64, 67, 68, 69, 70, 71, 74, 75, 76, 77, 78, 79, 80)
    facts = {rhs(i): "opaque" for i in opaque}
    facts.update({"_1": "supervisor", "_2": "id", rhs(7): gate > 0,
             "Gate::can_start(move _20)": gate > 1,
             "Supervisor::find_active_conflict(move _29, move _30)": gate == 2,
             "Supervisor::svc_mut(copy _1, move _2)": 1,
             "Option::<alloc::string::String>::is_some(move _54)": socket,
             "copy (((*_49).0: rustbox_init_core::ServiceConfig).29: bool)": notify == 3,
             "Option::<alloc::string::String>::is_some(move _62)": notify == 2,
             rhs(41): notify == 1, rhs(59): register, rhs(65): logger,
             "Option::<alloc::string::String>::None": 0,
             "SocketManager::mark_triggered(move _70, move _71)": "triggered",
             "SocketManager::get_listener_fd(move _73, move _74)": "listener",
             "const Option::<i32>::None": "absent",
             "Option::<RunningService>::as_mut(move _117)": 1,
             "discriminant(((*_115).23: service::PendingAction))": int(manual),
             "RunningService::start(copy _115)": failed,
             "core::result::Result::<(), alloc::string::String>::Ok(const ())": False,
             "discriminant(((*_115).13: core::option::Option<u32>))": pid,
             "PidIndex::insert(move _130, move _128, move _2)": 0,
             "Option::<alloc::string::String>::is_some(move _133)": socket,
             "RunningService::increase_delay(move _115)": "backoff",
             "SocketManager::reset_with_backoff(move _136, move _137, move _134)": 0,
             "<alloc::vec::Vec<Option<RunningService>> as Index<usize>>::index(move _142, move _17)": "slot",
             "Option::<RunningService>::as_ref(move _141)": "slot",
             "NotifyManager::unregister(move _144, move _145)": 0, rhs(110): unregister})
    for i in (5, 17, 28):
        facts[next(s[5:-1] for s in code[i] if s.startswith("_0 = core::result::Result::<(), alloc::string::String>::Err("))] = True
    env, trace = walk(code, facts)
    if gate:
        require("_20 = copy (((*_12).1: condition::Conditions).2: rustbox_init_core::Gate);" in trace, True)
    if gate != 3:
        require(env["_0"], True)
        return ("RunningService::start" in " ".join(trace), "_69" in env,
                "((*_44).14: service::ServiceState) = const ServiceState::Failed;" in trace)
    require(env["_0"], failed)
    require("_54 = &(((*_49).0: rustbox_init_core::ServiceConfig).18: core::option::Option<alloc::string::String>);" in trace, True)
    require(("_69" in env, env["_68"]), (socket, "listener" if socket else "absent"))
    start = trace.index("_0 = RunningService::start(copy _115)")
    require(trace.count(trace[start]), 1)
    require(trace[:start].count("((*_115).3: core::option::Option<i32>) = move _68;"), 1)
    require(env["((*_115).22: bool)"], False)
    cleared = "((*_115).23: service::PendingAction) = const PendingAction::None;" in trace[:start]
    delay = "((*_115).16: u64) = move _122;"
    require(delay in trace[:start], cleared)
    if cleared:
        require(trace[trace.index(delay)-1],
                "_122 = copy (((*_115).0: rustbox_init_core::ServiceConfig).20: u64);")
    if failed:
        require("_133 = &(((*_115).0: rustbox_init_core::ServiceConfig).18: core::option::Option<alloc::string::String>);" in trace, True)
    if any("PidIndex::insert(" in s for s in trace):
        require("_128 = copy ((((*_115).13: core::option::Option<u32>) as Some).0: u32);" in trace, True)
    if "_135" in env:
        require(env["_134"], "backoff")
        require(all(f"_{i} = &_47;" in trace for i in (72, 75, 138)), True)
    return cleared, "_129" in env, "_134" in env, "_135" in env


def reset(found):
    # Marking a socket inactive allows prepare_poll to consider it again.
    code = instructions(found["reset_with_backoff"][1])
    sig, body = found["reset_with_backoff::{closure#0}"]
    closure, = re.findall(r"\{closure@[^}]+\}", sig)
    require(capture("""_2 = Instant::now() =>
_4 = no_retag copy (_1.0: &core::time::Duration); _3 = copy (*_4); _0 = (move _2, move _3); return;""", graph(body)), {})
    require(code[4][1:3], ["_16 = &_3;", "_15 = "+closure+" { backoff: copy _16 };"])
    then = "core::bool::<impl bool>::then::<(Instant, Duration), "+closure+">(move _12, move _15)"
    rows = []
    for missing, zero in product((False, True), repeat=2):
        env, trace = walk(code, {
            "_1": "listeners", "_3": "delay", "SocketManager::find(move _5, move _2)": missing,
            "<alloc::vec::Vec<(alloc::string::String, SocketEntry)> as IndexMut<usize>>::index_mut(move _10, move _7)": "entry",
            "Duration::is_zero(move _14)": zero, then: lambda e: e["_12"]})
        writes = [s for s in trace if s.startswith("(((*_9).1: socket::SocketEntry)")]
        if missing:
            require(writes, [])
            continue
        require("_7 = copy ((_4 as Ok).0: usize);" in trace, True)
        require(env["_14"], "delay")
        require(writes[1:], ["(((*_9).1: socket::SocketEntry).3: core::option::Option<(rustbox_init_abi::time::Instant, core::time::Duration)>) = move _11;"])
        rows.append((env["(((*_9).1: socket::SocketEntry).2: bool)"], env["_11"]))
    return rows


def extract(text):
    name = "process_pending_restarts"
    pattern = r"^fn (?:supervisor|socket)::<impl at [^>]+>::((?:"+name+r"|reset_with_backoff)(?:::\{closure#[01]\})?|launch_by_id)\("
    found = {}
    for _, sig, body in bodies(text):
        if m := re.match(pattern, sig):
            require(m[1] in found, False)
            found[m[1]] = (sig, body)
    require(len(found), 6)
    const, = re.findall(r"^const supervisor::<impl at [^>]+>::"+name+
                        r"::\{closure#0\}::promoted\[0\]: &Option<u64> = \{\n(.*?)^}", text, re.M|re.S)
    due, ok, err = queue(found[name][1], found[name+"::{closure#0}"], found[name+"::{closure#1}"], const)
    code = instructions(found["launch_by_id"][1])
    guards = [launch(code, True, True, True, False, 0, False, False, False, i) for i in range(3)]
    rows = {}
    bit = (False, True)
    for case in product(bit, bit, bit, bit, range(4), bit, bit, bit):
        row = launch(code, *case)
        require(rows.setdefault(case[:4], row), row)
    values = ", ".join(str(rows[k]).lower() for k in sorted(rows))
    return (f"def guards : List Flags := {str(guards).lower()}\n"
            f"def threshold := {due}\ndef keepGoing := ({str(ok).lower()}, {str(err).lower()})\n"
            f"def decisions : List StartResult := [{values}]\n"
            f"def resets : List (Bool × Bool) := {str(reset(found)).lower()}")


def validate(arch, out):
    path, = (out/"build"/(arch+"-unknown-linux-musl/release/deps")).glob("rust_init-*.mir")
    text = path.read_text()
    template = (here/"RestartPath.lean.in").read_text()
    names = re.findall(r"^theorem (\w+)", template, re.M)
    require(len(names), 11)
    # Recheck the same release projection that supplied manualAfterExit.
    base, _ = (out/(arch+"-compose.lean")).read_text().split("#print axioms operand\n")
    proof = out/(arch+"-restart.lean")

    def emit(mir):
        return base + template.replace("-- RELEASE", extract(mir)) + "".join(
            "#print axioms "+n+"\n" for n in names)+"end Checked\n"

    proof.write_text(emit(text))
    check_lean(proof, names)
    print(arch, len(names), "restart theorems checked")

    # Change each independent decision in a copy of the compiler output.
    for anchor, old, new in (
        ("::process_pending_restarts::{closure#0}::promoted[0]: &Option<u64> = {",
         "Some(const 0_u64)", "Some(const 1_u64)"),
        ("::process_pending_restarts(_1:", "drop(_18) -> [return: bb24,", "drop(_18) -> [return: bb11,"),
        ("::launch_by_id(_1:", "const ServiceState::Failed;", "const ServiceState::Stopped;"),
        ("::launch_by_id(_1:", "[0: bb107, otherwise: bb103]", "[0: bb107, otherwise: bb107]"),
        ("::reset_with_backoff(_1:", "Not(move _13)", "move _13")):
        i = text.index(anchor)
        j = text.index("\n}", i)
        require(text[i:j].count(old), 1)
        text = text[:i] + text[i:j].replace(old, new) + text[j:]
    changed = emit(text)
    bad = out/(arch+"-restart-negative.lean")
    bad.write_text(changed)
    result = subprocess.run(["lean", "-j2", str(bad)], text=True, capture_output=True, timeout=120)
    bad.with_suffix(".log").write_text(result.stdout + result.stderr)
    errors = re.findall(r"\.lean:(\d+):\d+: error: Tactic `decide`", result.stdout)
    require(len(errors), result.stdout.count(": error:"))
    failures = {re.findall(r"^theorem (\w+)", "\n".join(changed.splitlines()[:int(line)]), re.M)[-1]
                for line in errors}
    expected = {"dueOnly", "afterAttempt", "noLaunch", "startEffects", "resetEffects"}
    require((result.returncode, result.stderr, failures), (1, "", expected))
    print(arch, len(expected), "changed restart paths rejected")
