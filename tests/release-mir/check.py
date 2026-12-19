"""Translate rustc 1.99 release MIR for PID 1 and filesystem decisions.

Trust rustc, this reader, derived equality and order, Rust core library contracts,
valid Rust values, and successful Linux clock samples. Reject other control flow,
side effects, incomplete matches, new operations and unvisited blocks.
"""
import argparse
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from contextlib import nullcontext
import os
from pathlib import Path
import re
import subprocess as sp
import sys

sys.dont_write_bytecode = True
import abi
import arm_fields
import arm_gp
import scalar
import routes
import signals
import shutdown_path
import launch_path
import notify_path
import init_paths
import availability
import assertions
import residual
import linux_io
import startup as startup_checks
import bindings
import bit_fields
import bit_reader
import budget
import byte_rules
import digits
import bzip_bits
import chains
import cli_ops
import codec_calls
import codec_state
import patch_search
import prefix
import diff_spans
import emission
import elf_headers
import elf_meta
import elf_notes
import elf_ranges
import elf_records
import elf_sections
import elf_words
import enum_eq
import file_ops
import fixed
import codebooks
import indexed
import pools
import selectors_arm
import arm_switch
import variants
import local_state
import callbacks
import transfer
import cursors
import range_coder
import bit_tree
import reservoir
import limbs
import find_args
import roots
import tokens
import file_results
import reports
import generator_scan
import dispatch
import classes
import name_selectors
import iteration
import trim
import byte_iter
import radix
import records
import system_io
import vectors
import flow
import compose
import session_errors
import diagnostic_status
import label_options
import copy_status, port_paths, output_path, restart_path, archive_path, archive_io, worker_path
import fs_ops
import help_text
import numeric
import open_options
import option_values
import ordering
import packed
import parse_ops
import accounts
import identity
import getconf_path
import primitive_bytes
import primitive_switch
import names
import linebreak
import sedes
import arm_tables
import two_way
import regex_bytes
import scanner
import compat
import archives
import objects
import libraries
import dwarf
import diffs
import generators
import calculator
import pkgconfig
import awktools
import jqtools
import compressiontools
import zstddecode
import zstdencode
import compcoltools
import filemagic
import timetools
import ordertools
import archivecmd
import numbertools
import armslices
import armoutput
import x86output
import initconfig
import coretools
import coredata
import initevents
import initplatform
import initboot
import initadmin
import macros
import predicates
import xargs_path
import backup_path
import stage_path
import move_mount
import copy_names
import link_metadata
import move_metadata
import link_trace, link_parents
import removal_path
import follow
import textstreams
import operands
import fileops
import listings
import utilities
import volumes
import systemtools
import consoletools
import sum_path
import logname_path
import users_path, zone_path
import interfaces
import systemcalls
import filebindings
import sysplatform
import fetchaccounts
import runs
import sed_script
import sets
import trie
import gregorian
import x86_state
import arm_operand
import display
import slot_reader
import stream_ops
import sys_calls
import sys_init
import text_ops
import values
import words

root = Path(__file__).resolve().parents[2]
used = set()


def check(ok, why):
    if not ok:
        raise ValueError(why)


def blocks(mir, name):
    # Require a unique declaration, then consume the entire executable part.
    (header, body), = re.findall(r"^((?:fn |const )(?:[^\n]*::)?" + name + r" \{)\n(.*?)^}", mir, re.S | re.M)
    if header.startswith("fn "):
        used.add(header)
    start = body.index("    bb0: {")
    prefix = body[:start]
    for line in map(str.strip, prefix.splitlines()):
        check(not line or line.startswith(("let ", "debug ", "scope ")) or line == "}", line)
    result = {}
    pos = start
    while pos < len(body):
        hit = re.compile(r"    (bb\d+): \{\n(.*?)^    }\n+|\Z", re.S | re.M).match(body, pos)
        check(hit and hit[1] not in result, body[pos:pos+100])
        result[hit[1]] = [s for s in map(str.strip, hit[2].splitlines())
                          if not re.fullmatch(r"Storage(?:Live|Dead)\(_\d+\);", s)]
        pos = hit.end()
    return result


def promoted(mir, name):
    ops, = blocks(mir, name + r"::promoted\[0\]: &\w+ =").values()
    check(ops[1:] == ["_0 = &_1;", "return;"], ops)
    return {"_1 = const 0_i32;": "0", "_1 = Gate::Ready;": ".ready", "_1 = Gate::Blocked;": ".blocked",
            "_1 = Gate::OptionalMissing;": ".optionalMissing",
            "_1 = ServiceState::Starting;": "starting",
            "_1 = const core::time::Duration::MAX;": "longest.toNat"}[ops[0]]


def fields(path, name, expected):
    # MIR uses declaration indices, including for records reordered by layout.
    source = Path(path).read_text()
    raw, = re.findall(r"(?:struct|enum) " + name + r" \{\n(.*?)^}", source, re.S | re.M)
    keys = []
    for line in raw.splitlines():
        line = line.split("//")[0].strip()
        if line:
            keys.append(re.fullmatch(r"(?:pub )?(\w+)(?:\: .+|\(.+\))?,", line)[1])
    for i, key in expected.items():
        check(keys[i] == key, (name, i, key))


def layout():
    cfg = "engines/init/src/lib.rs"
    svc = "applets/rust-init/src/service.rs"
    fields(cfg, "TimerEntry", {2: "interval", 3: "calendar", 4: "on_boot"})
    fields(cfg, "ServiceConfig", {18: "socket", 20: "restart_delay", 21: "restart_max_delay"})
    fields(svc, "PendingAction", {1: "Restart"})
    fields(svc, "RunningService", {0: "config", 1: "conditions", 13: "pid", 14: "state", 15: "restart_count",
                                   16: "current_delay", 18: "last_start", 22: "manually_stopped",
                                   23: "pending_action"})
    cond = "applets/rust-init/src/condition.rs"
    fields(cond, "Conditions", {0: "dynamic", 1: "fixed", 2: "current"})
    fields(cond, "Condition", {1: "blocking"})


# Only immutable reads of these projections are admitted.
opt = "core::option::Option<core::time::Duration>"
boot, interval = (f"((*_1).{i}: {opt})" for i in (4, 2))
calendar = "((*_1).3: alloc::string::String)"
service = {
    "&((*_1).14: service::ServiceState)": "state",
    "&((*_1).13: core::option::Option<u32>)": "pid",
    "copy ((*_1).22: bool)": "stopped",
    "discriminant(((*_1).23: service::PendingAction))": "action",
    "copy (((*_1).1: condition::Conditions).2: rustbox_init_core::Gate)": "g",
    "&(((*_1).0: rustbox_init_core::ServiceConfig).18: core::option::Option<alloc::string::String>)": "socket",
}
capture = {
    "no_retag copy (_1.0: &service::RunningService)": "svc",
    "no_retag copy (_1.1: &rustbox_init_abi::time::Instant)": "now",
}
retry_fields = {
    "((*_1).16: u64)": "prior",
    "((*_1).15: u32)": "count",
    "((*_1).18: rustbox_init_abi::time::Instant)": "last",
}
retry_inputs = {
    "copy (((*_1).0: rustbox_init_core::ServiceConfig).20: u64)": "initial",
    "copy (((*_1).0: rustbox_init_core::ServiceConfig).21: u64)": "cap",
    "Instant::now()": "(monoNow mono wall)",
}
timer = {"&" + calendar: "calendar", "discriminant(" + boot + ")": "boot",
         "discriminant(" + interval + ")": "interval"}
closure = r"\{closure@applets/rust-init/src/service.rs:\d+:\d+: \d+:\d+\}"

# Terms stand for values. Duration is represented by its total nanoseconds.
ops = {
    "retry_seconds": "backoff {0} {1}",
    "core::num::<impl u32>::saturating_add": "min ({0} + {1}) (2^32 - 1)",
    "<u64 as Ord>::max": "max {0} {1}",
    "<i128 as Ord>::max": "max {0} {1}",
    "<u64 as Ord>::min": "min {0} {1}",
    "<u128 as Ord>::min": "min {0} {1}",
    "core::num::<impl u64>::saturating_mul": "min ({0} * {1}) (2^64 - 1)",
    "core::num::<impl i128>::saturating_add": "sat ({0} + {1})",
    "core::num::<impl i128>::saturating_sub": "sat ({0} - {1})",
    "Duration::saturating_sub": "{0} - {1}",
    "Duration::as_nanos": "{0}",
    "Duration::from_secs": "{0} * 1000000000",
    "Duration::new": "newDuration {0} {1}",
    "<i128 as From<i64>>::from": "{0}",
    "Add": "wrap ({0} + {1})", "Mul": "wrap ({0} * {1})",
    "Div": "Int.tdiv {0} {1}", "Rem": "Int.tmod {0} {1}",
    "SystemTime": "{0}", "Instant": "{0}", "span": "rustSpan {0}",
    "Instant::duration_since": "elapsed {0} {1}",
    "<SystemTime as PartialOrd>::lt": "decide ({0} < {1})",
    "SystemTime::from_parts": "parts {0} {1}",
    "<Gate as PartialEq>::eq": "decide ({0} = {1})",
    "<Gate as PartialEq>::ne": "decide ({0} ≠ {1})",
    "Gate::can_start": "canStart {0}", "Gate::all_met": "allMet {0}",
    "poll_millis": "poll {0}", "Eq": "decide ({0} = {1})",
    "Option::<Duration>::is_some": "Option.isSome {0}",
    "Option::<Duration>::unwrap_or": "Option.getD {0} {1}",
    "Option::<u32>::is_some": "Option.isSome {0}",
    "Option::<alloc::string::String>::is_none": "Option.isNone {0}",
    "core::result::Result::<Duration, ()>::Ok": "some {0}",
    "core::bool::<impl bool>::then_some::<u64>": "if {0} then some {1} else none",
    "String::is_empty": "String.isEmpty {0}", "<String as Deref>::deref": "{0}",
    "Wakeup::<'_>::Calendar": "Wake.calendar {0}", "Wakeup::<'_>::InMillis": "Wake.ms {0}",
}


def rhs(expr, env, consts):
    def val(x):
        if x in consts:
            return consts[x]
        if (m := re.fullmatch(r"(?:copy |move |&)(_\d+)", x)):
            return env[m[1]]
        if (m := re.fullmatch(r"const (\d+)_(?:u32|u64|u128|i128|isize|i32)", x)):
            return m[1]
        raise ValueError(x)

    if expr in consts:
        return consts[expr]
    if expr.startswith("copy ") and expr[5:] in retry_fields:
        return env[retry_fields[expr[5:]]]
    if expr in ("const Option::<u64>::None", "const core::result::Result::<Duration, ()>::Err(())"):
        return "none"
    if expr == "Wakeup::<'_>::Dormant":
        return "Wake.dormant"
    if expr == "const false":
        return "false"
    if (m := re.fullmatch(r"copy \((_\d+)\.0: i128\)", expr)):
        return env[m[1]]
    if (m := re.fullmatch(r"copy \((_\d+)\.([01]): i64\)", expr)):
        return f"{env[m[1]]}.{1+int(m[2])}"
    if (m := re.fullmatch(r"move (_\d+) as (u32|u64|i128) \(IntToInt\)", expr)):
        a = env[m[1]]
        if m[2] == "i128":
            return f"(wrap (Int.ofNat {a}))"
        if a.startswith("(Int.t"):
            return f"(({a} % (2^{m[2][1:]} : Int)).toNat)"
        return f"({a} % 2^{m[2][1:]})"
    if (m := re.fullmatch(r"copy \(\(\*(_\d+)\)\.(16: u64|18: rustbox_init_abi::time::Instant)\)", expr)):
        check(env[m[1]] == "svc", expr)
        return "seconds" if m[2].startswith("16:") else "last"
    if (m := re.fullmatch(r"copy \(\*(_\d+)\)", expr)):
        return env[m[1]]
    if (m := re.fullmatch(closure + r" \{ self: copy _1, now: copy (_\d+) \}", expr)):
        check(env[m[1]] == "now" and env["_1"] == "svc", expr)
        return "(retryWait seconds last now)"
    if (m := re.fullmatch(r"core::bool::<impl bool>::then::<u64, " + closure + r">\(move (_\d+), move (_\d+)\)", expr)):
        return f"(if {env[m[1]]} then some {env[m[2]]} else none)"
    if (m := re.fullmatch(r"(\S.*)\(((?:(?:copy|move|const) [^(),]+(?:, )?)+)\)", expr)):
        fn = m[1]
        args = [val(a) for a in m[2].split(", ")]
        if fn == "clock":
            return {"0": "wall", "1": "mono"}[args[0]]
        if fn in ("Div", "Rem", "core::num::<impl u128>::div_ceil"):
            check(args[1].isdigit() and int(args[1]) > 0, expr)
            if fn.endswith("div_ceil"):
                return f"(({args[0]} + {int(args[1])-1}) / {args[1]})"
        if fn == "<i128 as Ord>::clamp":
            check(args[1] == "0" and args[2] == "(wrap (Int.ofNat (longest.toNat)))", args)
            return f"(max 0 (min {args[0]} {args[2]}))"
        if fn == "<ServiceState as PartialEq>::ne":
            check(args == ["state", "starting"], args)
            return "(!starting)"
        fmt = ops[fn]
        check(len(args) == fmt.count("{"), expr)
        return "(" + fmt.format(*args) + ")"
    return val(expr)


def translate(mir, signature, inputs, consts=None, mutate=False):
    b = blocks(mir, signature)
    visited = set()

    def path(label, env, stack, some=None):
        check(label not in stack, label)
        stack = stack | {label}
        visited.add(label)
        env = dict(env)
        lines = b[label]
        for i, line in enumerate(lines):
            last = i == len(lines)-1
            if line == "return;" and last:
                if mutate == "schedule":
                    return f"({env['prior']}, {env['count']}, {env['last']})"
                if mutate == "increase":
                    check(env["count"] == "count" and env["last"] == "last", env)
                    return f"({env['prior']}, {env['_0']})"
                return env["_1" if mutate else "_0"]
            if (m := re.fullmatch(r"goto -> (bb\d+);", line)) and last:
                return path(m[1], env, stack, some)
            if (m := re.fullmatch(r"switchInt\((?:copy|move) (_\d+)\) -> \[0: (bb\d+), otherwise: (bb\d+)\];", line)) and last:
                neg, pos = [path(n, env, stack, some) for n in (m[2], m[3])]
                return f"(if {env[m[1]]} then {pos} else {neg})"
            if (m := re.fullmatch(r"switchInt\(move (_\d+)\) -> \[1: (bb\d+), 0: (bb\d+), otherwise: (bb\d+)\];", line)) and last:
                optname = env[m[1]]
                check(optname in ("boot", "interval") and b[m[4]] == ["unreachable;"], line)
                visited.add(m[4])
                yes = path(m[2], env, stack, optname)
                no = path(m[3], env, stack, some)
                return f"(match {optname} with | some d => {yes} | none => {no})"
            if (m := re.fullmatch(r"\(\*_1\) = const Gate::(Blocked|OptionalMissing|Ready);", line)) and mutate is True:
                env["_1"] = "." + m[1][0].lower() + m[1][1:]
                continue
            assign = re.fullmatch(r"(.+?) = (.+?)(?: -> \[return: (bb\d+), unwind unreachable\])?;", line)
            check(assign and last == bool(assign[3]), line)
            dest = assign[1]
            if dest in retry_fields and mutate in ("schedule", "increase"):
                dest = retry_fields[dest]
            else:
                check(re.fullmatch(r"_\d+", dest), line)
            expr = assign[2]
            if expr == "RunningService::increase_delay(copy _1)" and mutate == "schedule":
                call = f"(increase {env['prior']} cap)"
                env["prior"], value = call + ".1", call + ".2"
            elif some and expr == "copy ((" + (boot if some == "boot" else interval) + " as Some).0: core::time::Duration)":
                value = "d"
            elif expr == "&(*_1)" and mutate:
                value = env["_1"]
            else:
                value = rhs(expr, env, consts or {})
            env[dest] = value
            if last:
                return path(assign[3], env, stack, some)
        raise ValueError(label)

    initial = {f"_{i}": v for i, v in enumerate(inputs.split(), 1)}
    if mutate in ("schedule", "increase"):
        initial.update({v: v for v in retry_fields.values()})
    result = path("bb0", initial, set())
    check(visited == set(b), (signature, set(b) - visited))
    return result


def clocks(abi):
    """Lower the clock read and nanosleep loop. Kernel responses are explicit inputs."""
    def formatted(signature):
        b = blocks(abi, signature)
        return "\n".join(k + " " + " ".join(v) for k, v in b.items())

    check(promoted(abi, "clock") == "0", "clock assertion")
    read = formatted(r"clock\(_1: i32\) -> timespec")
    check(read == """bb0 _2 = MaybeUninit::<timespec>::uninit() -> [return: bb1, unwind unreachable];
bb1 _6 = &mut _2; _5 = MaybeUninit::<timespec>::as_mut_ptr(move _6) -> [return: bb2, unwind unreachable];
bb2 _4 = clock_gettime(move _1, move _5) -> [return: bb3, unwind unreachable];
bb3 _3 = &_4; _9 = const time::clock::promoted[0]; switchInt(copy _4) -> [0: bb4, otherwise: bb5];
bb4 _8 = copy _2; _0 = MaybeUninit::<timespec>::assume_init(move _8) -> [return: bb6, unwind unreachable];
bb5 _7 = core::panicking::assert_failed::<i32, i32>(const core::panicking::AssertKind::Eq, move _3, move _9, const Option::<Arguments<'_>>::None) -> unwind unreachable;
bb6 return;""", "clock control flow")
    sleep = formatted(r"time::sleep\(_1: Duration\) -> \(\)")
    shape = """bb0 _5 = &_1; _4 = Duration::as_secs(move _5) -> [return: bb1, unwind unreachable];
bb1 _3 = move _4 as i64 (IntToInt); _8 = &_1; _7 = Duration::subsec_nanos(move _8) -> [return: bb2, unwind unreachable];
bb2 _6 = move _7 as i64 (IntToInt); _2 = timespec { tv_sec: copy _3, tv_nsec: copy _6 }; goto -> bb3;
bb3 _11 = &raw const _2; _12 = &raw mut _2; _10 = nanosleep(move _11, move _12) -> [return: bb4, unwind unreachable];
bb4 _9 = Lt(move _10, const 0_i32); switchInt(move _9) -> [0: bb9, otherwise: bb5];
bb5 _13 = get_errno() -> [return: bb6, unwind unreachable];
bb6 switchInt(copy _13) -> [#: bb7, otherwise: bb8];
bb7 goto -> bb3;
bb8 goto -> bb10;
bb9 goto -> bb10;
bb10 return;"""
    errno, = re.fullmatch(re.escape(shape).replace(r"\#", r"(\d+)"), sleep).groups()
    return """def readClock (r : Int) (out : Stamp) : Option Stamp :=
  if r = 0 then some out else none

def request (s n : Nat) : Stamp := (cast64 s, cast64 n)

def sleepTrace (t : Stamp) : List Reply → List Stamp × Bool
  | [] => ([t], false)
  | r :: rs =>
    if r.status < 0 then
      if r.errno = """ + errno + """ then
        let rest := sleepTrace r.remaining rs
        (t :: rest.1, rest.2)
      else ([t], true)
    else ([t], true)"""


def condition_poll(app):
    """Recognize the full slice traversal. A check supplies one Boolean per item."""
    b = blocks(app, r"poll\(_1: &mut Conditions\) -> Option<bool>")
    # Check iterator construction, recurrence, both exits and all writes.
    lines = [f"{k} " + " ".join(v) for k, v in b.items()]
    gates = []
    def policy(m):
        gates.append({"can_start": "canStart", "all_met": "allMet"}[m[1]])
        return "policy"
    normalized = re.sub(r"Gate::(can_start|all_met)", policy, "\n".join(lines))
    check(normalized == """bb0 _3 = copy ((*_1).2: rustbox_init_core::Gate); _2 = policy(move _3) -> [return: bb1, unwind unreachable];
bb1 _4 = copy ((*_1).1: rustbox_init_core::Gate); ((*_1).2: rustbox_init_core::Gate) = move _4; _6 = &((*_1).0: alloc::boxed::Box<[condition::Condition]>); _5 = <&alloc::boxed::Box<[Condition]> as IntoIterator>::into_iter(move _6) -> [return: bb2, unwind unreachable];
bb2 _7 = move _5; goto -> bb3;
bb3 _9 = &mut _7; _8 = <core::slice::Iter<'_, Condition> as Iterator>::next(move _9) -> [return: bb4, unwind unreachable];
bb4 _10 = discriminant(_8); switchInt(move _10) -> [0: bb7, 1: bb6, otherwise: bb5];
bb5 unreachable;
bb6 _11 = copy ((_8 as Some).0: &condition::Condition); _13 = &mut ((*_1).2: rustbox_init_core::Gate); _14 = copy ((*_11).1: bool); _15 = Condition::check(move _11) -> [return: bb8, unwind unreachable];
bb7 _17 = copy ((*_1).2: rustbox_init_core::Gate); _16 = policy(move _17) -> [return: bb10, unwind unreachable];
bb8 _12 = Gate::observe(move _13, move _14, move _15) -> [return: bb9, unwind unreachable];
bb9 goto -> bb3;
bb10 _18 = Ne(copy _16, copy _2); _0 = core::bool::<impl bool>::then_some::<bool>(move _18, move _16) -> [return: bb11, unwind unreachable];
bb11 return;""", "unsupported condition iterator")
    before, after = gates
    return f"""def sampleGate (old fixed : Gate) (xs : List InitGate.Sample) : Gate × Option Bool :=
  let g := xs.foldl (fun a s => observe a s.blocking s.met) fixed
  let ready := {after} g
  (g, if ready ≠ {before} old then some ready else none)"""


def wait_status(core):
    b = blocks(core, r"decode_wait_status\(_1: i32\) -> \(i32, i32\)")
    text = "\n".join(" ".join(v) for v in b.values())
    pattern = """_2 = BitAnd(copy _1, const #_i32); switchInt(copy _2) -> [0: bb1, otherwise: bb2];
_4 = Shr(copy _1, const #_i32); _3 = BitAnd(move _4, const #_i32); _0 = (move _3, const 0_i32); goto -> bb3;
_5 = Add(const #_i32, copy _2); _0 = (move _5, copy _2); goto -> bb3;
return;"""
    check(list(b) == ["bb0", "bb1", "bb2", "bb3"], text)
    mask, shift, high, bias = re.fullmatch(re.escape(pattern).replace(r"\#", r"(\d+)"), text).groups()
    check(int(shift) < 32, shift)
    return f"""def decodeWait (s : BitVec 32) : BitVec 32 × BitVec 32 :=
  let sig := s &&& {mask}
  if sig = 0 then (s.sshiftRight {shift} &&& {high}, 0) else ({bias} + sig, sig)"""



def path_suffix(mir):
    # Preserve closure identity between the iterator site and its two bodies.
    def body(signature):
        return "\n".join(k + " " + " ".join(v) for k, v in blocks(mir, signature).items())
    text = body(r"ending\(_1: &\[u8\]\) -> &\[u8\]")
    c, d = dict.fromkeys(re.findall(r"\{closure@crates/rustbox-sys/src/primitives/files.rs:\d+:\d+: \d+:\d+\}", text))
    pred = body(r"ending::\{closure#0\}\(_1: &mut " + re.escape(c) + r", _2: &u8\) -> bool")
    bump = body(r"ending::\{closure#1\}\(_1: " + re.escape(d) + r", _2: usize\) -> usize")
    byte, = re.fullmatch(r"bb0 _3 = copy \(\*_2\); _0 = Ne\(copy _3, const (\d+)_u8\); return;", pred).groups()
    step, = re.fullmatch(r"bb0 _0 = Add\(copy _2, const (\d+)_usize\); return;", bump).groups()
    shape = """bb0 _5 = core::slice::<impl [u8]>::iter(copy _1) -> [return: bb1, unwind unreachable];
bb1 _4 = &mut _5; _3 = <core::slice::Iter<'_, u8> as Iterator>::rposition::<PRED>(move _4, const ZeroSized: PRED) -> [return: bb2, unwind unreachable];
bb2 _2 = Option::<usize>::map_or::<usize, STEP>(move _3, const #_usize, const ZeroSized: STEP) -> [return: bb3, unwind unreachable];
bb3 _8 = RangeTo::<usize> { end: copy _2 }; _7 = <[u8] as Index<RangeTo<usize>>>::index(copy _1, move _8) -> [return: bb4, unwind unreachable];
bb4 _0 = const b"@" as &[u8] (PointerCoercion(Unsize, Implicit)); _6 = core::slice::<impl [u8]>::ends_with(move _7, copy _0) -> [return: bb5, unwind unreachable];
bb5 switchInt(move _6) -> [0: bb7, otherwise: bb6];
bb6 goto -> bb11;
bb7 _10 = PtrMetadata(copy _1); _9 = Lt(copy _2, move _10); switchInt(move _9) -> [0: bb9, otherwise: bb8];
bb8 _0 = const b"@" as &[u8] (PointerCoercion(Unsize, Implicit)); goto -> bb10;
bb9 _0 = const b"@" as &[u8] (PointerCoercion(Unsize, Implicit)); goto -> bb10;
bb10 goto -> bb11;
bb11 return;"""
    pattern = re.escape(shape).replace(r"\#", r"(\d+)").replace("@", r"([/.]*)")
    default, dot, slash, plain = re.fullmatch(pattern, text.replace(c, "PRED").replace(d, "STEP")).groups()
    tail = {"": ".plain", "/": ".slash", "/.": ".dot"}
    suffix = f"""def suffix (xs : List UInt8) : BuildContracts.Tail :=
  let n := endPos xs
  let trimmed := xs.drop (xs.length - n)
  if trimmed.take {len(dot)} == {list(dot[::-1].encode())} then {tail[dot]}
  else if decide (n < xs.length) then {tail[slash]} else {tail[plain]}"""
    terms = f"""def hit (b : UInt8) := b != {byte}
def afterIndex (i : Nat) := (i + {step}) % 2^64
def fallback : Nat := {default}
"""
    return terms, suffix



def generate(arch, core, abi, app, files):
    defs = []
    def emit(sig, *args, **kw):
        defs.append(f"def {sig} := {translate(*args, **kw)}")
    for fn, sig in [("observe", "observe (g : Gate) (blocking met : Bool) : Gate"),
                    ("can_start", "canStart (g : Gate) : Bool"), ("all_met", "allMet (g : Gate) : Bool")]:
        change = fn == "observe"
        tail = r"\(_1: &mut Gate, _2: bool, _3: bool\) -> \(\)" if change else r"\(_1: Gate\) -> bool"
        emit(sig, core, fn + tail, "g blocking met" if change else "g",
             {f"const Gate::{fn}::promoted[0]": promoted(core, fn)}, change)
    emit("backoff (prior cap : Nat) : Nat", core, r"retry_seconds\(_1: u64, _2: u64\) -> u64", "prior cap")
    emit("poll (n : Nat) : Nat", core, r"poll_millis\(_1: Duration\) -> u64", "n")
    emit("wake (boot interval : Option Nat) (calendar : String) (up : Nat) (prev : Option Nat) : Wake",
         core, r"wakeup\(_1: &TimerEntry, _2: Duration, _3: Option<Duration>\) -> Wakeup<'_>", "timer up prev", timer)
    emit("rustSpan (ns : Int) : Nat", abi, r"span\(_1: i128\) -> Duration", "ns",
         {"const time::span::promoted[0]": promoted(abi, "span")})
    emit("parts (s n : Int) : Int", abi, r"from_parts\(_1: i64, _2: i64\) -> SystemTime", "s n")
    for name, ty in [("monoNow", "Instant"), ("wallNow", "SystemTime")]:
        emit(name + " (mono wall : Int × Int) : Int", abi, r"now\(\) -> " + ty, "")
    emit("elapsed (a b : Int) : Nat", abi, r"duration_since\(_1: Instant, _2: Instant\) -> Duration", "a b")
    emit("elapsedOp (a b : Int) : Nat", abi, r"sub\(_1: Instant, _2: Instant\) -> Duration", "a b")
    emit("since (start : Int) (mono wall : Int × Int) : Nat", abi,
         r"elapsed\(_1: Instant\) -> Duration", "start", {"Instant::now()": "(monoNow mono wall)"})
    emit("wallSince (a b : Int) : Option Nat", abi,
         r"duration_since\(_1: SystemTime, _2: SystemTime\) -> core::result::Result<Duration, \(\)>", "a b")
    for name, fn, ty in [("later", "add", "Instant"), ("earlier", "sub", "Instant"), ("wallAdd", "add", "SystemTime")]:
        emit(name + " (t : Int) (d : Nat) : Int", abi, fn + r"\(_1: " + ty + r", _2: Duration\) -> " + ty, "t d")
    emit("retryWait (seconds : Nat) (last now : Int) : Nat", app,
         r"retry_in_ms::\{closure#0\}\(_1: " + closure + r"\) -> u64", "closure", capture)
    emit("increase (prior cap : Nat) : Nat × Nat", app,
         r"increase_delay\(_1: &mut RunningService\) -> Duration", "svc", retry_inputs, "increase")
    emit("schedule (stable : Bool) (prior cap initial count : Nat) (last : Int) (mono wall : Int × Int) : Nat × Nat × Int",
         app, r"schedule_retry\(_1: &mut RunningService, _2: bool\) -> \(\)", "svc stable", retry_inputs, "schedule")
    emit("retry (starting : Bool) (pid : Option Nat) (stopped : Bool) (action : Nat) (g : Gate) "
         "(socket : Option String) (seconds : Nat) (last now : Int) : Option Nat", app,
         r"retry_in_ms\(_1: &RunningService, _2: Instant\) -> Option<u64>", "svc now",
         {**service, "const service::RunningService::retry_in_ms::promoted[0]": promoted(app, "retry_in_ms")})
    defs.extend([condition_poll(app), wait_status(core), clocks(abi)])
    terms, suffix = path_suffix(files)
    return "\n".join(defs) + "\n" + terms, suffix, slot_reader.generate(files, blocks) + "\n" + file_ops.generate(files, arch, blocks)


def compile_mir(arch):
    for name in ("rustbox-init-core", "rustbox-init-abi", "rust-init", "rustbox-sys"):
        path = out / f"{arch}-{name}.mir"
        path.unlink(missing_ok=True)
        command = ["cargo", "rustc", "--frozen", "--release", "--target", arch + "-unknown-linux-musl", "-p", name]
        if name == "rust-init":
            command += ["--bin", name]
        sp.run(command + ["--", "--emit=mir=" + str(path)], check=True)
        yield path.read_text()


def full_release(arch):
    target = arch + "-unknown-linux-musl"
    build = out / "build"
    env = dict(os.environ, RUSTFLAGS="-C force-unwind-tables=no --emit=mir",
               RUSTC_WRAPPER=str(Path(__file__).with_name("expand.py").resolve()))
    sp.run(["make", "release", "TARGET=" + target, "TARGET_DIR=" + str(build)], env=env, check=True)
    deps = build / target / "release/deps"
    inputs = []
    for crate in ("rustbox_init_core", "rustbox_init_abi", "rust_init", "rustbox_sys"):
        path, = deps.glob(crate + "-*.mir")
        inputs.append(path)
    return inputs, sorted(deps.glob("*.mir"))


def inventory(arch, inputs, files, jobs=1):
    types = out / "reader"
    sp.run(["cargo", "build", "--frozen", "--manifest-path", str(values.here / "types/Cargo.toml"),
            "--features", "lines", "--bin", "release-types", "--target-dir", str(types)], check=True)
    checked, ctfe, expected = values.validate(arch, files[0].parent, out, types / "debug/release-types")
    layouts = words.validate(arch, files, out, ctfe)
    check(checked.keys().isdisjoint(layouts), "overlapping value and layout proofs")
    checked.update(layouts)
    fields("crates/rustbox-init-abi/src/fs.rs", "OpenOptions", {0: "read", 1: "write", 2: "flags", 3: "mode"})
    options = open_options.validate(arch, inputs[1], out)
    check(checked.keys().isdisjoint(options), "overlapping open option proofs")
    checked.update(options)
    startup = abi.validate(arch, files, out)
    check(checked.keys().isdisjoint(startup), "overlapping ABI proofs")
    checked.update(startup)
    fields("engines/elf/src/section.rs", "SectionHeader", {1: "sh_type"})
    fields("engines/primitive-core/src/acl_xattr.rs", "PosixAclEntry", {0: "tag"})
    fields("applets/primitives/src/partitions.rs", "MbrEntry", {2: "sys"})
    for path in ("engines/primitive-core/src/fxhash.rs", "engines/lilytub-lalr/src/lib.rs"):
        fields(path, "FxMap<K, V>", {0: "slots", 1: "entries"})
    fields("applets/rust-init/src/signal.rs", "ControlServer", {2: "clients"})
    fields("applets/rust-init/src/signal.rs", "ControlClient", {0: "stream"})
    fields("applets/rust-init/src/notify.rs", "NotifyManager", {0: "sockets"})
    fields("applets/primitives/src/partitions.rs", "MbrHeader", {1: "entries"})
    fields("crates/rustbox-sys/src/sandbox.rs", "SandboxSpec<'a>", dict(enumerate(records.fields)))
    families = (patch_search, prefix, diff_spans, emission, trie, gregorian, x86_state, arm_operand, sets, enum_eq, arm_fields, arm_gp, scalar, routes,
                   signals, shutdown_path, launch_path, notify_path, linux_io, startup_checks, codec_calls, codec_state, fixed, codebooks, indexed, pools, selectors_arm, arm_switch, variants, local_state, callbacks, transfer, cursors, range_coder, bit_tree, reservoir, limbs, find_args, roots, tokens, help_text, budget,
                   primitive_bytes, option_values, sys_calls, ordering, bit_fields, bit_reader, bzip_bits, primitive_switch, names, linebreak, sedes, arm_tables, two_way, regex_bytes, scanner, compat, archives, objects, libraries, dwarf, diffs, generators, calculator, pkgconfig, awktools, jqtools, compressiontools, zstddecode, zstdencode, compcoltools, filemagic, timetools, ordertools, archivecmd, numbertools, armslices, armoutput, x86output, initconfig, coretools, coredata, initevents, initplatform, initboot, initadmin, macros, predicates, textstreams, operands, fileops, listings, utilities, volumes, systemtools, consoletools, interfaces, systemcalls, filebindings, sysplatform, fetchaccounts, runs, sed_script, sys_init,
                   byte_rules, digits, fs_ops, packed, text_ops, cli_ops, file_results, reports, generator_scan, dispatch, classes, name_selectors,
                   iteration, trim, byte_iter, radix, records, system_io, vectors, numeric, parse_ops, accounts, identity, getconf_path, stream_ops,
                   elf_words, elf_records, elf_ranges, elf_headers, elf_meta, elf_notes, elf_sections, link_metadata, sum_path, logname_path, users_path, zone_path)
    # Independent proof families write separate artifacts. Preserve the
    # serial merge order and require every result before linking callbacks.
    with ProcessPoolExecutor(jobs) if jobs > 1 else nullcontext() as pool:
        pending = [pool.submit(f.validate, arch, files, out) for f in families] if pool else []
        for i, family in enumerate(families):
            additions = pending[i].result() if pool else family.validate(arch, files, out)
            check(checked.keys().isdisjoint(additions), f"overlapping {family.__name__} proofs")
            checked.update(additions)
        checked.update(bindings.validate(arch, files, out, checked))
        selection = port_paths.command_contract(arch, files, out)
        check(checked.keys().isdisjoint(selection), "overlapping command proof")
        checked.update(selection)
        calls = chains.validate(arch, files, out, checked, pool)
    check(checked.keys().isdisjoint(calls), "overlapping call traces")
    checked.update(calls)
    checked.update(display.validate(arch, files, out, checked))
    derived = Counter()
    decisions = covered = total = duplicates = constants = 0
    with (out / (arch + ".tsv")).open("w") as table:
        print("mir", "line", "checked_here", "signature", "emission", "decision", "family", "certificate",
              sep="\t", file=table)
        for path in files:
            with path.open() as source:
                for line, row in enumerate(source, 1):
                    if not row.startswith("fn "):
                        continue
                    key = path.name, line, row.rstrip()
                    constant = key in ctfe
                    decision = path in inputs and key[2] in used
                    family, proof = checked.pop(key, ("", ""))
                    hit = decision or bool(proof)
                    if path.name.startswith("elf-"):
                        check(hit, f"missing ELF contract for {key}")
                    if path.name.startswith("compcol-") and key[2].startswith((
                            "fn bits::", "fn mtf_ops::", "fn sais::", "fn sais_", "fn bzip2::bits::",
                            "fn bzip2::encoder::", "fn bzip2::crc::")):
                        check(hit, f"missing bit stream contract for {key}")
                    if info := values.derived(key[2]):
                        check(hit, f"unproved generated method {key}")
                        derived[path.stem, info[1].split("::")[-1], info[2]] += 1
                    print(*key[:2], int(hit), key[2], "ctfe" if constant else "runtime", int(decision),
                          family, proof, sep="\t", file=table)
                    covered += hit
                    decisions += decision
                    duplicates += decision and bool(proof)
                    constants += constant and hit
                    total += 1
    check(derived == expected and expected, ("derive mismatch", expected-derived, derived-expected))
    print(arch, sum(derived.values()), "generated methods matched and checked")
    check(not checked and decisions == len(used) == 71, (len(checked), decisions, len(used)))
    print(arch, covered, "of", total, "emitted bodies checked,", total-covered, "outside this checker,",
          constants, "constant-evaluation bodies checked,", duplicates, "overlapping checks")
    check(covered == total, (arch, "uncovered release MIR bodies", total-covered))


def regression(arch, core, abi, app, files):
    def replace(text, old, new):
        check(text.count(old) == 1, old)
        return text.replace(old, new)

    # Wrong polling unit. Clamp a relative instant to boot. Retry the wrong errno.
    core = replace(core, "const 1000000_u128", "const 100000_u128")
    old = "_3 = core::num::<impl i128>::saturating_sub(move _4, move _5) -> [return: bb2, unwind unreachable];"
    abi = replace(abi, old, old.replace("bb2", "bb3") + """
    }

    bb3: {
        _3 = <i128 as Ord>::max(copy _3, const 0_i128) -> [return: bb2, unwind unreachable];""")
    abi = replace(abi, "switchInt(copy _13) -> [4: bb7, otherwise: bb8];",
                  "switchInt(copy _13) -> [5: bb7, otherwise: bb8];")
    # Optional conditions once hid the loss of a mandatory one and blocked manual restart.
    for reg in ("_3", "_17", "_11"):
        old = f"Gate::can_start(move {reg})"
        app = replace(app, old, old.replace("can_start", "all_met"))
    begin = files.index("fn ending(")
    end = files.index("\n}", begin)
    files = files[:begin] + replace(files[begin:end], 'const b"/"', 'const b""') + files[end:]
    # Send the source name twice, retry creation on ENOENT, and unlink a directory as a file.
    files = replace(files, "move _23, move _24, move _27, move _28, move _4)",
                    "move _23, copy _24, move _27, move _24, move _4)")
    files = replace(files, "((_19 as Err).0: i32)) -> [17: bb14", "((_19 as Err).0: i32)) -> [2: bb14")
    begin = re.search("^fn " + file_ops.impl + "unlink_at[(]", files, re.M).start()
    end = files.index("\n}", begin)
    files = files[:begin] + replace(files[begin:end], "_20 = const 512_i32;", "_20 = const 0_i32;") + files[end:]
    begin = re.search("^fn " + file_ops.impl + "reopen_data", files, re.M).start()
    end = files.index("\n}", begin)
    files = files[:begin] + replace(files[begin:end], "_19 = const 1_i32;", "_19 = const 0_i32;") + files[end:]
    begin = files.index("fn raw(_1: i32)")
    end = files.index("\n}", begin)
    files = files[:begin] + replace(files[begin:end], "Lt(copy _1, const 0_i32)", "Lt(copy _1, const 1_i32)") + files[end:]
    begin = files.index("fn clean(")
    end = files.index("\n}", begin)
    files = files[:begin] + replace(files[begin:end], "const 46_u8", "const 47_u8") + files[end:]
    begin = re.search("^fn " + file_ops.impl + "slot[(]", files, re.M).start()
    end = files.index("\n}", begin)
    slot = replace(files[begin:end], "Err(const 1_i32)", "Err(const 13_i32)")
    slot = replace(slot, "_43 = &((*_1).5:", "_43 = &((*_1).6:")
    files = files[:begin] + slot + files[end:]
    files = replace(files, "switchInt(copy ((_14 as Err).0: i32)) -> [2: bb19, otherwise: bb18];",
                    "switchInt(copy ((_14 as Err).0: i32)) -> [20: bb19, otherwise: bb18];")
    return generate(arch, core, abi, app, files)


def verify(arch, generated, mode=""):
    source = "import Std\n"
    for name in ("InitGate", "InitRetry", "InitTimer", "InitClock", "BuildContracts", "FileEffects"):
        text = Path(f"proofs/{name}.lean").read_text()
        source += text[text.index("namespace " + name):].split("def main (")[0] + "\n"
    template = Path(__file__).with_name("Refine.lean.in").read_text()
    functions, suffix, operations = generated
    path = Path(__file__).with_name("Path.lean.in").read_text().replace("-- REVERSE_SUFFIX", suffix)
    files = Path(__file__).with_name("Files.lean.in").read_text().replace("-- FILE_MIR", operations)
    if mode == "-witness":
        template = template.split("-- RELEASE_MIR")[0] + "-- RELEASE_MIR\n" + path.split("theorem trim")[0]
        template += files.split("-- SELECT_PROOFS")[0]
        template += Path(__file__).with_name("Counterexamples.lean.in").read_text()
    else:
        selection = Path(__file__).with_name("Select.lean.in").read_text()
        files = files.replace("-- SELECT_PROOFS", selection)
        parents = Path(__file__).with_name("Parent.lean.in").read_text()
        files = files.replace("-- PARENT_PROOFS", parents)
        template = template.replace("end InitRelease", path + "\n" + files + "\nend InitRelease")
    source += template.replace("-- RELEASE_MIR", functions)
    names = re.findall(r"^theorem (\w+)", template, re.M)
    check(len(names) >= (15 if mode == "-witness" else 80) and template.count("-- RELEASE_MIR") == 1, "incomplete proof template")
    source += "".join(f"\n#print axioms InitRelease.{name}" for name in names) + "\n"
    proof = out / (arch + mode + ".lean")
    proof.write_text(source)
    result = sp.run(["lean", "-j2", "-M1500", str(proof)], capture_output=True, text=True, timeout=120)
    log = proof.with_suffix(".log")
    log.write_text(result.stdout + result.stderr)
    if mode == "-negative":
        # Only failures in the intended theorems count. A syntax error is not a pass.
        bad = set()
        for line in re.findall(r"\.lean:(\d+):\d+: error: (?:unsolved goals|Tactic `rfl` failed|`grind` failed)", result.stdout):
            prefix = "\n".join(source.splitlines()[:int(line)])
            bad.add(re.findall(r"^theorem (\w+)", prefix, re.M)[-1])
        expected = {"pollCorrect", "deadlines", "sleepCorrect", "changes", "retryCorrect", "endingCorrect",
                    "renameCorrect", "createCorrect", "removeCorrect", "reopenCorrect", "rawCorrect",
                    "cleanCorrect", "selectCorrect", "missingCorrect", "inputSlotsCorrect"}
        check(result.returncode == 1 and not result.stderr and bad == expected
              and result.stdout.count(": error:") == len(expected), (bad, log))
        print(arch, "Lean rejected fifteen altered decisions")
        return
    check(result.returncode == 0 and not result.stderr and "warning:" not in result.stdout, log)
    uses = re.findall(r"'InitRelease\.(\w+)' (?:depends on axioms: \[([^\]]*)\]|does not depend on any axioms)", result.stdout)
    check([n for n, _ in uses] == names, log)
    for name, used in uses:
        check({a.strip() for a in used.split(",") if a} <= {"propext", "Classical.choice", "Quot.sound"}, (name, used))
    print(arch, len(names), "counterexamples checked" if mode else "refinement theorems checked")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--full", action="store_true", help="build all release binaries and check value operations across all MIR files")
    parser.add_argument("-j", "--jobs", type=int, default=1, help="parallel proof families in a full run")
    args = parser.parse_args()
    if args.jobs < 1:
        parser.error("--jobs must be positive")
    out = args.output.resolve()
    out.mkdir(parents=True)
    os.chdir(root)
    check(sp.check_output(["rustc", "--version"], text=True).startswith("rustc 1.99.0 "), "expected Rust 1.99.0")
    if sys.platform == "darwin":
        sysroot = sp.check_output(["rustc", "--print", "sysroot"], text=True).strip()
        os.environ["DYLD_LIBRARY_PATH"] = str(Path(sysroot) / "lib")
    layout()
    for arch in ("aarch64", "x86_64"):
        used.clear()
        if args.full:
            inputs, files = full_release(arch)
            texts = [p.read_text() for p in inputs]
        else:
            texts = list(compile_mir(arch))
        verify(arch, generate(arch, *texts))
        if args.full:
            inventory(arch, inputs, files, args.jobs)
            flow.validate(arch, files, out)
            residual.validate(arch, files, out)
            compose.validate(arch, out)
            copy_status.validate(arch, out)
            port_paths.validate(arch, out)
            output_path.validate(arch, out)
            session_errors.validate(arch, files, out)
            diagnostic_status.validate(arch, files, out)
            label_options.validate(arch, files, out)
            restart_path.validate(arch, out)
            xargs_path.validate(arch, files, out)
            backup_path.validate(arch, files, out)
            stage_path.validate(arch, files, out)
            move_mount.validate(arch, files, out)
            copy_names.validate(arch, files, out)
            move_metadata.validate(arch, files, out)
            link_trace.validate(arch, files, out)
            link_parents.validate(arch, files, out)
            removal_path.validate(arch, files, out)
            follow.validate(arch, files, out)
            archive_path.validate(arch, out)
            archive_io.validate(arch, files, out)
            workers = worker_path.validate(arch, files, out)
            init_paths.validate(arch, files, out)
            init_paths.archives(arch, files, out, workers)
            availability.validate(arch, files, out)
            assertions.validate(arch, files, out)
        altered = regression(arch, *texts)
        verify(arch, altered, "-negative")
        verify(arch, altered, "-witness")
