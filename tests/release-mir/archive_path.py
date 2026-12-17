"""Follow Zstandard EOF through both consumer adapters into a named output."""
import re
import subprocess
from itertools import product

from compose import require, walk
from values import bodies, check_lean, here, instructions

JOB = "compress::run::{closure#11}"
BODY = JOB + "::{closure#1}"
READ = "decode_with::{closure#2}"
COPY = "archive::copy"
VISIT = "decode_with::{closure#1}"


def read(arch, out):
    result, closures = {}, {}
    deps = out / "build" / (arch + "-unknown-linux-musl/release/deps")
    for crate, names in (
        ("compression", ["decode", "decode::{closure#0}", "decode_with", VISIT, READ]),
        ("primitive_core", [COPY]),
        ("archive", ["combined", "compress::run", "input", "input::{closure#0}", JOB, BODY, BODY+"::{closure#1}",
                     "output", "stage", "decode_limited", "decode_limited::{closure#1}"]),
    ):
        for path in deps.glob("rustbox_"+crate+"-*.mir"):
            text = path.read_text()
            for _, sig, body in bodies(text):
                name = sig[3:].split("(")[0]
                if name in names:
                    require(name in result, False)
                    result[name] = instructions(body)
                    if "closure#" in name:
                        closures[name] = re.search(r"{closure@[^}]+}", sig)[0]
            for name, index, expected in (("input", 0, 'const b"-"'), ("output", 0, 'const b"-"'), ("decode_with", 0, "Format::Zstd"),
                                          ("decode_with", 1, "Format::Plain"), (READ, 3, "InputEmpty"),
                                          (READ, 4, "StreamEnd")):
                if name in names and "fn "+name+"(" in text:
                    label = re.escape(f"{name}::promoted[{index}]")
                    block, = re.findall(r"^const "+label+r": [^\n]+\n(.*?)^}", text, re.M | re.S)
                    require(instructions(block), [["_1 = "+expected+";", "_0 = &_1;", "return;"]])
        require(set(names) <= result.keys(), True)
    # Match the actual closure type at each construction to its emitted
    # body. For trait objects check the borrow and unsizing as well.
    for parent, child, var, ref, dst in (
        ("compress::run", JOB, 438, None, None), (JOB, BODY, 41, None, None),
        ("input", "input::{closure#0}", 21, None, None),
        (BODY, BODY+"::{closure#1}", 19, 18, 17),
        ("decode_limited", "decode_limited::{closure#1}", 21, 20, 19),
        ("decode", "decode::{closure#0}", 7, 6, 5),
        ("decode_with", VISIT, 72, 71, 70), ("decode_with", READ, 114, 127, 126)):
        ops = [op for b in result[parent] for op in b]
        require(sum(op.startswith(f"_{var} = {closures[child]} ") for op in ops), 1)
        if ref:
            require(f"_{ref} = &mut _{var};" in ops, True)
            require(sum(op.startswith(f"_{dst} = copy _{ref} as &mut dyn ") for op in ops), 1)
    return result


def paths(code, arch, limited, broken, flush, dictionary):
    events = []

    def run(name, facts, pc=0):
        # Long callable types are matched by their unique call and operands.
        graph = code[name]
        args = {f"_{i}": None for i in range(1, 8)}
        for expr, value in facts.items():
            if expr.startswith("..."):
                expr, = [s.split(" = ",1)[1].split(" -> [",1)[0] for b in graph for s in b
                         if " = " in s and expr[3:] in s]
            args[expr] = value
        if pc:
            graph = [[f"goto -> bb{pc};"]] + graph[1:]
        result, trace = walk(graph, args)
        require(result["_0"] in (0,1), True)
        return bool(result["_0"]), trace

    # Terminal read starts in InputEmpty with consumed input, before EOF.
    # The source returns zero. Use the actual end==0 test to select finish.
    def terminal(env):
        events.append("read")
        result, trace = run(READ, {
            "<compcol::Status as PartialEq>::eq(move _4, const "+READ+"::promoted[4])": False,
            "<compcol::Status as PartialEq>::eq(move _18, const "+READ+"::promoted[3])": True,
            "copy (*_90)": 0, "copy (*_91)": 0, "copy (*_92)": False,
            "<Vec<u8> as DerefMut>::deref_mut(move _95)": 1, "...::call_mut(move _94, move _26)": 0,
            "copy ((_24 as Continue).0: usize)": 0, "copy (*_97)": lambda e: e["(*_96)"],
            "discriminant((*_99))": 1, "copy (*_100)": lambda e: e["(*_98)"],
            "PushDecoder::finish(move _38)": lambda e: events.append("finish") or broken,
            "...>(move _37, const ZeroSized:": lambda e: e["_37"],
            "Result::<usize, String>::Ok(const 0_usize)": 0})
        require([s for s in trace if " = const StreamEnd;" in s],
                [] if result else ["(*_101) = const StreamEnd;"])
        return result

    def copy(reader):
        # None for the byte count. Model the terminal iteration of the copy loop.
        return run(COPY, {"_3": 0, "Option::<u64>::unwrap_or(move _8, const u64::MAX)": 2**64-1,
            "<u64 as Ord>::min(move _7, const 16384_u64)": 16384, "move _6 as usize (IntToInt)": lambda e: e["_6"],
            "<[u8; 16384] as IndexMut<RangeTo<usize>>>::index_mut(move _13, move _14)": 1,
            "...::call_mut(copy _1, move _11)": reader, "copy ((_9 as Continue).0: usize)": 0,
            "Option::<u64>::is_none(move _19)": True,
            "core::result::Result::<(), String>::Ok(const ())": 0})[0]

    def drain(env):
        events.append("drain")

        def finished(_):
            return run(READ, {"<compcol::Status as PartialEq>::eq(move _4, const "+READ+"::promoted[4])": True,
                "copy (*_83)": 0, "copy (*_84)": 0, "copy (*_85)": True,
                "Result::<usize, String>::Ok(const 0_usize)": 0})[0]
        return copy(finished)

    def visit(env):
        def consume(e):
            if limited:
                return run("decode_limited::{closure#1}", {"copy (*_11)": False,
                    "rustbox_primitive_core::archive::copy(move _3, move _7, const core::option::Option::<u64>::None)":
                        lambda _: copy(terminal)})[0]

            def adapter(_):
                return run(BODY+"::{closure#1}", {
                    "rustbox_primitive_core::archive::copy(move _2, move _3, const core::option::Option::<u64>::None)":
                        lambda _: copy(terminal)})[0]
            return run("decode::{closure#0}", {"...::call_mut(move _5, move _4)": adapter})[0]
        return run(VISIT, {"...::call_mut(move _5, move _3)": consume})[0]

    def decode_with(env):
        # Start after format selection, with a nonempty Zstandard prefix.
        result, trace = run("decode_with", {"_7": 8, "_65": "Zstd", "_6": "buffer",
            "<Format as PartialEq>::ne(move _75, const decode_with::promoted[1])": True,
            "<Format as PartialEq>::eq(move _79, const decode_with::promoted[0])": True,
            "core::option::Option::<Box<dyn compcol::Decoder>>::is_none(move _100)": True,
            "core::option::Option::<Arc<Dictionary>>::as_deref(move _104)": dictionary,
            "PushDecoder::new()": 1, "<Dictionary as Clone>::clone(move _106)": 1,
            "PushDecoder::with_dict(move _107)": 1, "Box::<PushDecoder>::new(move _102)": 1,
            "Vec::<u8>::resize(move _109, const 16384_usize, const 0_u8)": 1,
            "...::call_mut(move _70, move _125)": visit,
            "rustbox_primitive_core::archive::copy(move _130, move _132, const core::option::Option::<u64>::None)": drain}, 63)
        require("_127 = &mut _114;" in trace and "_125 = (copy _126,);" in trace, True)
        require("_131 = &mut _114;" in trace, "drain" in events)
        require("_102 = PushDecoder::with_dict(move _107)" in trace, dictionary)
        return result

    def bounded(env):
        events.append("bounded")
        return run("decode_limited", {"Cell::<u64>::new(const 0_u64)": 0, "alloc::vec::Vec::<u8>::new()": 1,
            "decode_with(move _1, move _2, move _17, move _19)": decode_with,
            "...::call_mut(move _4, move _33)": lambda e: events.append("flush") or flush,
            "Cell::<u64>::get(move _40)": 8,
            "core::result::Result::<(u64, u64), alloc::string::String>::Ok(move _38)": 0})[0]

    def direct(env):
        events.append("direct")
        return run("decode", {"decode_with(move _1, move _2, move _3, move _5)": decode_with})[0]

    result, _ = run(BODY, {"_2": 3, "copy (*_83)": True,
        "<&[u8] as PartialEq<&[u8; 7]>>::ne(copy _84, const "+BODY+"::promoted[1])": True,
        "core::bool::<impl bool>::then_some::<rustbox_compression::Format>(move _10, move _11)": 1,
        "core::slice::<impl [u8]>::ends_with(move _86, move _13)": False,
        "copy (*_87)": False, "copy (*_88)": 2**64-1, "copy (*_89)": 2**64-1-int(limited),
        "decode(move _9, move _90, move _91, move _17)": direct,
        "decode_limited(move _9, move _92, move _93, move _25, move _27, move _30, move _12)": bounded,
        "copy (*_96)": False, "copy (*_108)": True, "...::fsync_fd(move _79, copy _2, const false)": 0,
         "core::result::Result::<(), alloc::string::String>::Ok(const ())": 0})
    require(events[:3], ["bounded" if limited else "direct", "read", "finish"])
    require(events[3:], [op for op in ("drain", "flush") if op in events])

    # A failed publish of a named output must return through the enclosing
    # job without attempting removal of its source, even with remove=true.
    # Recheck the stage suffix for replacement of existing regular files
    # and symlinks, in addition to the missing target in archivePaths.
    # First temporary acquired, finish failed, cleanup may itself fail.
    fs = "rustbox_sys::primitives::Files::<'_>::"
    field = {"aarch64": 2, "x86_64": 3}[arch]

    def replacement(env):
        for mode, cleanup in product((0o100644, 0o120777), (0, 1)):
            failed, ops = run("stage", {"_3": True,
                "core::slice::<impl [u8]>::is_empty(copy _2)": False,
                "core::slice::<impl [u8]>::ends_with(copy _2, move _8)": False,
                "core::slice::<impl [u8]>::ends_with(copy _2, move _10)": False,
                fs+"stat(copy _1, copy _2, const false)": 0,
                f"copy (((_12 as Ok).0: libc::stat).{field}: u32)": mode,
                "BitAnd(move _16, const 61440_u32)": lambda e: e["_16"] & 61440,
                "<core::ops::RangeInclusive<i32> as Iterator>::next(move _26)": 1,
                "...::call(move _43, move _44)": 0, "...::call_once(move _54, move _55)": 1,
                fs+"unlink(move _1, move _64)": cleanup})
            require([s for s in ops if "::unlink(" in s], ["_63 = "+fs+"unlink(move _1, move _64)"])
            require("_65 = &_29;" in ops and failed and not any("rename" in s for s in ops), True)
        return failed

    published, _ = run("output", {
        "<&[u8] as PartialEq<&[u8; 1]>>::eq(move _8, const output::<impl FnOnce(i32, &[u8]) -> Result>::promoted[0])": False,
        "publish::<impl FnOnce(i32, &[u8]) -> Result>(move _1, copy _2, move _3, move _4, move _5, move _6)": replacement})
    failed, trace = run(JOB, {"_11": True,
        "...(copy _87, move _36, move _37, move _29, move _38, move _41)": published,
        "core::result::Result::<(), alloc::string::String>::Ok(const ())": 0}, 50)
    require(any("retire(" in s or "unlink(" in s for s in trace), False)

    # Successful open/fstat of a named input, and both close outcomes.
    # Continue through the loop's job call and the compressor arm of
    # combined. All standard Result adapters preserve the error bit.
    if failed:
        callback, _ = run("input::{closure#0}", {"...::call_once(move _3, move _4)": failed})
        for close in (False, True):
            read, ops = run("input", {
                "<&[u8] as PartialEq<&[u8; 1]>>::eq(move _6, const input::<impl FnOnce(&mut Source, &FileStat) -> Result>::promoted[0])": False,
                "rustbox_sys::primitives::Files::<'_>::open_file_read(copy _1, copy _2)": 0,
                "copy ((_7 as Continue).0: i32)": 4, "...::fstat_fd(move _19, move _20)": 0,
                "...>(move _17, move _21)": lambda e: e["_17"] or callback,
                "...::close_fd(move _30, move _31)": close})
            require(sum("::close_fd(" in s for s in ops), 1)
            app, _ = run("compress::run", {**{f"_{i}": None for i in (7,13,18,19,23,24,252,259,273)},
                "_460": False, "...(move _437, copy _431, move _438)": read}, 815)
            command, _ = run("combined", {"_34": b"zstd", "PtrMetadata(copy _34)": 4,
                "compress::run(copy _34, move _35)": app}, 7)
            failed &= command
    return result, "drain" in events, "flush" in events, failed


def table(code, arch):
    rows = [paths(code, arch, *args) for args in product((False, True), repeat=4)]
    return str(rows).lower()


def validate(arch, out):
    code = read(arch, out)
    base = (out / (arch+"-compose.lean")).read_text()
    base += (out / (arch+"-abi.lean")).read_text().removeprefix("import Std")
    base = re.sub(r"^#print axioms .+\n", "", base, flags=re.M)
    template = (here/"ArchivePath.lean.in").read_text()
    names = re.findall(r"^theorem (\w+)", template, re.M)
    require(len(names), 4)
    positive = out / (arch+"-archive-path.lean")
    positive.write_text(base+template.replace("@terminal@", table(code, arch))+
                        "".join("#print axioms Checked."+n+"\n" for n in names))
    check_lean(positive, names)

    # Each changed branch converts an error into success. Check them
    # independently to prevent one counterexample masking the others.
    terms = []
    for key, block, old, new in ((READ, 39, "1: bb41", "1: bb40"), (COPY, 8, "1: bb11", "1: bb15"),
                                 ("decode_limited", 11, "1: bb13", "1: bb12"), (JOB, 52, "1: bb54", "1: bb86")):
        ops = code[key][block]
        term = ops[-1]
        require(term.count(old), 1)
        ops[-1] = term.replace(old, new)
        terms.append(table(code, arch))
        ops[-1] = term
    negative = out / (arch+"-archive-path-negative.lean")
    negative.write_text("import Std\n"+"".join(
        template.split("theorem framePublication")[0].replace("@terminal@", rows)
            .replace("namespace Checked", f"namespace Changed{i}") + f"end Changed{i}\n"
        for i, rows in enumerate(terms)))
    r = subprocess.run(["lean", "-j2", str(negative)], capture_output=True, text=True, timeout=120)
    negative.with_suffix(".log").write_text(r.stdout+r.stderr)
    errors = re.findall(r"\.lean:(\d+):\d+: error: Tactic .decide.", r.stdout)
    lines = [str(i+1) for i, s in enumerate(negative.read_text().splitlines()) if s == "  by decide"]
    require((r.returncode, r.stderr, r.stdout.count("error:"), errors), (1, "", len(terms), lines))
    print(arch, len(code), "archive bodies,", len(names), "theorems,", len(terms), "mutants rejected")
