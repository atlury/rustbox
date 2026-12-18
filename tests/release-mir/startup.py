"""Bind both CLI runtimes, PID 1 selection, and all startup policy rows."""
import re
import subprocess
import abi
from compose import require, walk
from values import bodies, check_lean, here, instructions


def extract(arch, files, changes=None):
    templates = (here/"Startup.mir.in").read_text().strip()
    arm = arch == "aarch64"
    templates = templates.replace("$char", "u8" if arm else "i8")
    templates = templates.replace("$get", "90" if arm else "125").replace("$set", "91" if arm else "126")
    patterns = {}
    for item in templates.split("\n\n"):
        head, pattern = item.split("\n", 1)
        key, sig = head.split(" ", 1)
        patterns["fn "+sig+" {"] = key, pattern
    hits, params, code = {}, {}, {}
    for crate in ("rustbox_sys", "rustbox_init_abi"):
        path, = [p for p in files if p.name.startswith(crate+"-")]
        text = path.read_text()
        init = crate == "rustbox_init_abi"
        for pos, sig, b in bodies(text):
            if sig not in patterns:
                continue
            key, pattern = patterns[sig]
            raw = abi.graph(b)
            if key == "stdio":
                addr, = re.findall(r"alloc_id: (alloc\d+), meta: 10", raw)
                literal, = set(re.findall("^"+addr+r" \(size: 10, align: 1\) \{\n +([0-9a-f ]+)│ .*\n}", text, re.M))
                require(bytes.fromhex(literal), b"/dev/null\0")
                raw = raw.replace("alloc_id: "+addr+",", "alloc_id: devnull,")
                if init:
                    pattern = pattern.replace("= fcntl(", "= libc::fcntl(").replace("= errno()", "= get_errno()")
            else:
                require(init, key == "start")
            if changes and key in changes:
                old, new = changes[key]
                require(raw.count(old), 1)
                raw = raw.replace(old, new)
            fields = abi.capture(pattern, raw)
            if fields is None:
                raise ValueError(("unexpected startup graph", sig))
            for name, value in fields.items():
                require(params.setdefault(name, value), value)
            if key == "stdio" and init:
                key = "initStdio"
            require(key in code, False)
            code[key] = instructions(b)
            hits[path.name, text.count("\n", 0, pos)+1, sig] = "startup", key
    require(len(hits), 7)
    return params, code, hits


def guards(code):
    # Every equality pattern on (real, effective, saved), plus failed reads.
    triples = [None, (0,0,0), (0,0,1), (0,1,0), (0,1,1), (0,1,2)]
    def read(ids):
        def populate(env):
            if ids is not None:
                env["_3"], env["_4"], env["_5"] = ids
            return int(ids is None)
        return populate

    calls = ("getauxval(const 23_u64)",
             "prctl(const 38_i32, const 1_i32, const 0_i32, const 0_i32, const 0_i32)",
             "close_extra_fds(move _2)", "limit_caps(copy _1)",
             "limit_resources(move _1)", "reserve_stdio()")
    for profile in range(20):
        def run(u, g, mask):
            facts = {name: mask >> i & 1 for i, name in enumerate(calls)}
            facts[calls[-1]] ^= 1
            env, path = walk(code, dict(facts, _1=profile, _2=1) | {
                "getresuid(move _8, move _9, move _10)": read(u),
                "getresgid(move _18, move _19, move _20)": read(g)})
            invalid = any(ids is None or len(set(ids)) != 1 for ids in (u, g))
            expected = []
            for i, call in enumerate(calls):
                if i == 2 and profile in (2,12) or i == 4 and profile in (2,7,8,9,12):
                    continue
                expected.append(call)
                if mask >> i & 1 or invalid:
                    failed = True
                    break
            else:
                failed = False
            ops = [s.partition(" = ")[2] for s in path]
            require((env["_0"], [s for s in ops if s in calls]), (failed, expected))
        for u in triples:
            for g in triples:
                run(u, g, 0)
        for failures in range(64):
            run((1000,)*3, (100,)*3, failures)


def regression(arch, files, out, source, fields):
    # Each change preserves the graph shape. Require all six independent
    # observations to succeed before mutation and fail afterwards.
    bad, _, _ = extract(arch, files, {
        "stdio": ("const 2621440_i32", "const 1_i32"),
        "start": ("[1: bb24,", "[2: bb24,"),
        "limits": ("120_u64", "121_u64"),
        "caps": ("const 9_u64", "const 8_u64"),
        "closeExtra": ("const 3_u32", "const 4_u32"),
        "initArgs": ("[2: bb25,", "[3: bb25,")})
    require({k for k in bad if bad[k] != fields[k]}, {"output","pid","cpu","ownerMask","low","pass0"})
    defs = re.sub(r"^(?:set_option maxRecDepth .*? in\n)?(?:private )?theorem .*?(?=\n\n|\Z)",
                  "", source, flags=re.M|re.S)
    cases = (
        "(reserve (fun _ _ => (-1,9)) (fun i _ => i)).1 = [Event.check 0 1, .reserve 0 0, .check 1 1, .reserve 1 0x280000, .check 2 1, .reserve 2 1]",
        "(entry 1 0 true (fun _ _ => (0,0)) (fun _ _ => 0) []).2 = Entry.boot",
        "(policy 0).2.2.2 = some 120", "(policy 3).2.1 = some 9",
        "ranges @low@ [4] = [(3,3)]", "(policy 2).1 = Extra.inherit")
    src = defs+"\n"+"".join("example : "+c+" := by decide\n" for c in cases)+"end Checked\n"
    text = re.sub(r"@(\w+)@", lambda m: fields[m[1]], src)
    text += "namespace Changed\n"+re.sub(r"@(\w+)@", lambda m: bad[m[1]], src.removeprefix("import Std"))+"end Changed\n"
    path = out/(arch+"-startup-negative.lean")
    path.write_text(text)
    p = subprocess.run(["lean", "-j2", str(path)], text=True, capture_output=True, timeout=120)
    path.with_suffix(".log").write_text(p.stdout+p.stderr)
    errors = re.findall(r"\.lean:(\d+):\d+: error: Tactic .decide.", p.stdout)
    lines = [str(i) for i,s in enumerate(text.splitlines(),1) if s.startswith("example :")]
    require((p.returncode, p.stderr, p.stdout.count("error:"), errors), (1, "", len(cases), lines[len(cases):]))


def validate(arch, files, out):
    fields, code, hits = extract(arch, files)
    guards(code["initArgs"])
    source = (here/"Startup.lean.in").read_text()
    require(set(re.findall(r"@(\w+)@", source)), set(fields))
    names = re.findall(r"^theorem (\w+)", source, re.M)
    require(set(h[1] for h in hits.values()) <= set(names), True)
    proof = out/(arch+"-startup.lean")
    proof.write_text(re.sub(r"@(\w+)@", lambda m: fields[m[1]], source)
                     +"".join("#print axioms "+n+"\n" for n in names)+"end Checked\n")
    check_lean(proof, names)
    regression(arch, files, out, source, fields)
    print(arch, len(names), "startup theorems, 2000 guard cases and six mutations rejected")
    return hits
