"""Check text applet diagnostics, including the call site, bytes and termination."""
import re
from abi import graph
from values import bodies, check_lean, here


def validate(arch, files, out):
    pending, hits = {}, {}
    def expect(crate, claim, sig, code):
        pending["rustbox_"+crate, "fn "+sig+" {"] = claim, code
    for item in (here/"Reports.mir.in").read_text().strip().split("\n\n"):
        head, code = item.split("\n",1)
        crate, claim, sig = head.split(" ",2)
        expect(crate, claim, sig, code)
    for name in ("sdiff","cmp","diff3","patch","diff","grep"):
        if name == "grep":
            arg = "execute(move _1, const core::option::Option::<u8>::None)"
        else:
            method = "execute" if name == "diff" else name
            arg = f"compare::{method}(move _1)"
        sig = ("run" if name == "grep" else name)+"(_1: &[&[u8]]) -> Result<(), String>"
        expect("grep","outcome" if name not in ("diff","grep") else None, sig,
               f'_2 = {arg} -> [return: bb1, unwind unreachable];\n'
               f'_0 = finish(const "{name}", move _2) -> [return: bb2, unwind unreachable];\nreturn;')
    # Rust 1.99's format string encodes byte lengths, a display slot and a terminator.
    for crate, name in [("jq","jq"),("primitives","flock"),("sed","sed")]:
        sed = crate == "sed"
        msg, status = (1,2) if sed else (2,1)
        sig = "die(_1: &str, _2: i32)" if sed else "fail(_1: i32, _2: &str)"
        prefix = name+": "
        template = rf'\x{len(prefix):02x}{prefix}\xc0\x01\n\x00'
        code = f"""_9 = &_{msg}; _11 = core::fmt::rt::Argument::<'_>::new_display::<&str>(move _9) -> [return: bb1, unwind unreachable];
_10 = [move _11]; _12 = &_10; _8 = Arguments::<'_>::new::<{5+len(prefix)}, 1>(const b"{template}", move _12) -> [return: bb2, unwind unreachable];
_7 = format(move _8) -> [return: bb3, unwind unreachable];
_6 = must_use::<String>(move _7) -> [return: bb4, unwind unreachable];
_5 = &_6; _4 = String::as_bytes(move _5) -> [return: bb5, unwind unreachable];
_3 = write_fd(const 2_i32, move _4) -> [return: bb6, unwind unreachable];
drop(_3) -> [return: bb7, unwind unreachable];
drop(_6) -> [return: bb8, unwind unreachable];
_0 = exit(move _{status}) -> unwind unreachable;"""
        if name == "flock":
            code = code.replace("format(", "alloc::fmt::format(").replace("String", "alloc::string::String")
            code = code.replace("write_fd(", "rustbox_sys::write_fd(")
        expect(crate,"onError",sig+" -> !",code)
    # Compare the final nonreturning call, including all formatting bytes.
    for crate, name, slot, ret, status in (
            ("jq", "run", 0, "filter::Program", 3), ("jq", "run", 4, "Option<V>", 5),
            ("primitives", "flock", 0, "Options<'_>", 64)):
        ty = "String" if crate == "jq" else "alloc::string::String"
        expect(crate, "onError", f"{name}::{{closure#{slot}}}(_1: @{name}{slot}@, _2: {ty}) -> {ret}",
               f"_5 = &_2; _4 = <{ty} as Deref>::deref(move _5) -> [return: bb1, unwind unreachable];\n"
               f"_3 = fail(const {status}_i32, move _4) -> unwind unreachable;")
    for name, slot, ret, msg in (("helpers::number", 1, "T", "invalid numeric argument"),
                                 ("flock", 3, "(u64, u32)", "invalid timeout")):
        expect("primitives", "onError", f"{name}::{{closure#{slot}}}(_1: @literal{slot}@) -> {ret}",
               f'_2 = fail(const 64_i32, const "{msg}") -> unwind unreachable;')
    for i, (ret, status, reason) in enumerate((
            ("Lock", 66, "cannot open lock file"), ("core::option::Option<Duration>", 65, "lock failed"),
            ("i32", 69, "cannot run command")), 6):
        label = reason+" (Linux errno "
        tag = chr(len(label)) if len(label) >= 32 else rf"\x{len(label):02x}"
        expect("primitives", "onError", f"flock::{{closure#{i}}}(_1: @lock{i}@, _2: i32) -> {ret}",
               rf"""_9 = &_2; _11 = core::fmt::rt::Argument::<'_>::new_display::<i32>(move _9) -> [return: bb1, unwind unreachable];
_10 = [move _11]; _12 = &_10; _8 = Arguments::<'_>::new::<{len(label)+5}, 1>(const b"{tag}{label}\xc0\x01)\x00", move _12) -> [return: bb2, unwind unreachable];
_7 = alloc::fmt::format(move _8) -> [return: bb3, unwind unreachable];
_6 = must_use::<alloc::string::String>(move _7) -> [return: bb4, unwind unreachable];
_5 = &_6; _4 = <alloc::string::String as Deref>::deref(move _5) -> [return: bb5, unwind unreachable];
_3 = fail(const {status}_i32, move _4) -> unwind unreachable;""")
    for path in files:
        crate = path.name.split("-")[0]
        if crate not in {key[0] for key in pending}:
            continue
        text = path.read_text()
        # Resolve each closure once, then require the same site at every use.
        tags = {}
        for owner, template in list(pending):
            if owner == crate and (tag := re.search(r"@\w+@", template)):
                before, after = template.split(tag[0])
                sites = re.findall("^"+re.escape(before)+r"(\{closure@applets/[^}]+\})"+re.escape(after)+"$", text, re.M)
                if sites:
                    site, = sites
                    if site in tags or tag[0] in tags.values():
                        raise ValueError(template)
                    tags[site] = tag[0]
        def resolve(row):
            return re.sub(r"\{closure@[^}]+\}", lambda m: tags.get(m[0], m[0]), row)
        for pos,sig,body in bodies(text):
            key = crate, resolve(sig)
            if key not in pending:
                continue
            claim, expected = pending[key]
            actual = resolve(graph(body))
            if claim == "writeResult":
                site, = re.findall(r"^fn write_fd::\{closure#0\}\(_1: (\{closure@[^}]+\})",text,re.M)
                expected = expected.replace("@SITE@", site)
            if actual != expected:
                raise ValueError(sig)
            pending[key] = None, None
            if claim and claim != "-":
                hits[path.name,text.count("\n",0,pos)+1,sig] = "reports",claim
    if any(code for _,code in pending.values()) or len(hits) != 26:
        raise ValueError("missing diagnostic graph")
    base = (here/"file_results.lean.in").read_text().split("-- Bytes in a read event")[0]
    dest = out/(arch+"-reports.lean")
    dest.write_text(base+(here/"Reports.lean.in").read_text())
    check_lean(dest,["writeResult","onError","outcome","aliasMode","statusByte","threadError",
                     "mountError","mountRead","mountColumn","awkExit"])
    print(arch,len(hits),"error reporting and text dispatch bodies")
    return hits
