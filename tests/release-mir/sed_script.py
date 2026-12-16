"""Release contracts for sed and ed."""
from pathlib import Path
from abi import graph
from values import bodies, check_lean, declarations
from sys_calls import check

here = Path(__file__).parent


def constant(mir, header, value):
    _, block = mir.split(header+" = {")
    body = block.split("bb0: {",1)[1].split("\n}",1)[0]
    check(" ".join(body.split()) == "_1 = "+value+"; _0 = &_1; return; }", header)


def validate(arch, files, out):
    app, = [p for p in files if p.name.startswith("rustbox_sed-")]
    path, = [p for p in files if p.name.startswith("rustbox_sedes-")]
    text = path.read_text()
    types = declarations(out/(arch+".types"))
    table = types[path.stem]
    check(table["script::Rd"] == [["named d p"]], "reader fields")
    for ty, tags, kind in (("ParseError","Bad MissingLabel Refused","tuple 0"),
                           ("Text","Buffer Replacement Regex","unit")):
        check(table["script::"+ty] == [[t,str(i),kind] for i,t in enumerate(tags.split())], ty)
    for key, value in (
        ("::match_slash::promoted[0]: &core::ops::Range<i32>",
         "core::ops::Range::<i32> { start: const 0_i32, end: const 256_i32 }"),
        ("const normalize_text::promoted[0]: &Text", "Text::Buffer"),
    ):
        constant(text,key,value)
    for ty, fields in (
        ("Parser", "opts cmds sites engines engine_map blocks labels jumps reads"),
        ("Script", "reads cmds sites engines quiet"), ("Site", "engine no_sub"),
        ("Cmd", "a1 a2 bang kind"), ("Jump", "cmd name"), ("Opts", "ere null_data"),
    ):
        check(table["script::"+ty] == [["named "+fields]], ty)
    check(table["regex::Regex"][0][0].split()[15] == "nsub", "capture count")
    check(table["script::Addr"] == [
        ["Null","0","unit"], ["Num","1","tuple 0"], ["NumMod","2","tuple 0 1"],
        ["Step","3","tuple 0"], ["StepMod","4","tuple 0"], ["Last","5","unit"],
        ["Regex","6","tuple 0"]], "address tags")
    check(table["script::Kind"][3:6] ==
          [[k,str(i),"tuple 0"] for i,k in enumerate(("B","T","TT"),3)], "branch tags")
    check(table["script::Rep"] == [["Lit","0","tuple 0"],["Group","1","tuple 0"]], "replacement")
    for ty, fields in (
        ("script::Subst", "site rep max_id global print numb"),
        ("runs::Runs", "at on chains watched watching hint armed len clock out due flip regs"),
        ("regex::Occ", "ver hi grown e"),
        ("exec::Config", "quiet posix_eof separate unbuffered delim line_len"),
        ("exec::Line", "buf off chomped"), ("exec::Stream", "fd buf missing_newline"),
        ("exec::Input", "files next fp buf pos end eof line_number bad_count reset_at_next_file unbuffered"),
        ("exec::Exec", "sc cfg line hold accum input out range replaced append reads regs occ last_site runs hot"),
        ("ed::Input", "buf off"), ("ed::Buffer", "rows dot dirty incomplete"),
        ("exec::Hot", "op addr bang chain site j next"),
    ):
        source = types[app.stem] if ty.startswith(("ed::","exec::")) else table
        check(source[ty] == [["named "+fields]], ty)
    kinds = "Block EndBlock Label B T TT A Read I C D DD Eq F G GG H HH L N NN P PP Q QQ S X Y Z"
    check([tag[:2] for tag in table["script::Kind"]] ==
          [[k,str(i)] for i,k in enumerate(kinds.split())], "command tags")
    for key, code in (
        ("[0]: &&[u8; 1]", '_1 = const b"-";'),
        ("[1]: &core::ops::RangeInclusive<u8>",
         "_1 = core::ops::RangeInclusive::<u8>::new(const 9_u8, const 13_u8) -> "
         "[return: bb1, unwind unreachable]; } bb1: {"),
    ):
        _, block = text.split("::program::promoted"+key+" = {")
        actual = block.split("bb0: {",1)[1].split("\n}",1)[0]
        check(" ".join(actual.split()) == code+" _0 = &_1; return; }", key)
    check(text.count("::program::{constant#0}: usize = const 256_usize;") == 1, "translation table")
    check(table["regex::Mode"] == [[k,str(i),"unit"] for i,k in enumerate(("Bool","Span","Caps"))],
          "capture mode")
    interpreter = app.read_text()
    constant(interpreter, "::do_list::promoted[0]: &core::ops::Range<u8>",
             "core::ops::Range::<u8> { start: const 32_u8, end: const 127_u8 }")
    constant(interpreter, "const exec::replace::promoted[0]: &u8", "const 10_u8")
    for func, values in (("const edit", ["n","=","wq","j"]),
                         ("ed::<impl at applets/sed/src/ed.rs:76:1: 76:12>::change", ["i",".","d","i","a"])):
        for i,v in enumerate(values):
            constant(interpreter, f"{func}::promoted[{i}]: &&[u8; {len(v)}]", f'const b"{v}"')
    constant(interpreter, "const edit::promoted[4]: &[&[u8]; 0]", "[]")
    check(types[app.stem]["ScriptArg"] == [["Text","0","tuple 0"],["File","1","tuple 0"]],
          "script arguments")
    sys, = [t for k,t in types.items() if k.startswith("rustbox_sys-")]
    check(sys["rewrite::Edited"] == [["Continue","0","unit"], ["Quit","1","tuple 0"],
          ["Failed","2","tuple 0"], ["Unreadable","3","tuple 0"]], "edit outcomes")
    for i,v in enumerate(("--version","--help","--")):
        constant(interpreter, f"const run::promoted[{i}]: &&[u8; {len(v)}]", f'const b"{v}"')
    constant(interpreter, "const backup_name::promoted[0]: &u8", "const 42_u8")
    constant(interpreter, "const backup_name::promoted[1]: &&[u8; 1]", 'const b"*"')
    pending, hits = {}, {}
    for stem, suffix, labels, extra in (
        ("SedScript", "sed-script", "number terminator label bracket slash unescape script", ["escapes"]),
        ("SedAction", "sed-action", "engine address textLine replacement finish", ["escapedToken","interval"]),
        ("SedPlan", "sed-plan", "program jumpTable hot flips", ["translate","accepts","braces","skip"]),
        ("SedIO", "sed-io", "flush fill openNext readLine lastFile initState newline output "
         "pattern appendQueue readSpace", ["resetRange"]),
        ("SedMatch", "sed-match", "site periodic range expand substitute listLine",
         ["splice","numericRange","captured","numericEntry"]),
        ("SedCycle", "sed-cycle", "cycle runLoop replace", ["chains","decimal","segment","lastChange"]),
        ("Ed", "ed-rows", "line edAddress printRows change editor byteCount", ["indices","undo","joinRows","insertion","history"]),
        ("SedDriver", "sed-driver", "driver compile report interpret validate rewrite backup",
         ["sameParent","order","operands"]),
    ):
        names = labels.split()
        for item in (here/(stem+".mir.in")).read_text().strip().split("\n\n"):
            name, rest = item.split(" ", 1)
            sig, expected = rest.split("\n", 1)
            check(name in names and sig not in pending, sig)
            names.remove(name)
            pending[sig] = name, expected, stem not in ("SedScript","SedAction") and name != "program"
        check(not names, "missing "+stem)
        proofs = labels.split()+extra
        dest = out/(arch+"-"+suffix+".lean")
        dest.write_text((here/(stem+".lean.in")).read_text() +
                        "".join("#print axioms "+n+"\n" for n in proofs)+"end Checked\n")
        check_lean(dest,proofs)
    for src, mir in ((path,text), (app,interpreter)):
        for pos, sig, body in bodies(mir):
            if sig in pending:
                name, expected, in_app = pending.pop(sig)
                check((src == app) == in_app, sig)
                check(graph(body) == expected, sig)
                hits[src.name, mir.count("\n",0,pos)+1, sig] = "sed_script", name
    check(not pending, "script coverage")
    print(arch,len(hits),"script contracts")
    return hits
