"""Release contracts for sed and ed."""
from pathlib import Path
from abi import graph
from values import bodies, check_lean, declarations, instructions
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
    branches = {}
    for src, mir in ((path,text), (app,interpreter)):
        for pos, sig, body in bodies(mir):
            if sig in pending:
                name, expected, in_app = pending.pop(sig)
                check((src == app) == in_app, sig)
                check(graph(body) == expected, sig)
                if name in ('driver','compile','finish','report'):
                    check(name not in branches, name)
                    branches[name] = instructions(body)
                hits[src.name, mir.count("\n",0,pos)+1, sig] = "sed_script", name
    check(not pending, "script coverage")
    (callback,) = [instructions(body) for _,sig,body in bodies(interpreter)
                   if sig.startswith('fn run::{closure#4}::{closure#0}(')]
    check(callback == [['_3 = move (_1.0: rustbox_sedes::script::Parser);',
                        '_0 = rustbox_sedes::script::Parser::finish(move _3, move _2) '
                        '-> [return: bb1, unwind unreachable];'],['return;']], 'sed finish callback')
    branch_projection(arch,out,branches,{k:v for k,v in hits.items() if v[1] in branches})
    print(arch,len(hits),"script contracts")
    return hits


def branch_projection(arch, out, code, hits):
    """Follow the first unresolved jump on the ordinary, non-editing path."""
    from launch_path import project, verify

    def extract(c):
        driver,compile_script,finish,report = (c[k] for k in ('driver','compile','finish','report'))
        # The enclosing graph checks bind the callbacks. Model and_then on
        # successful parsing and map_err on a failed finish.
        return dict(
            entry=project(driver,{329:0},{},329,{426:'[.compileScript]',330:'[.other]'}),
            prepare=project(compile_script,{},{
                2:'parse' if '::parse_all(' in compile_script[2][-1] else 'other',
                3:'finishScript' if '::and_then::' in compile_script[3][-1] else 'other',
                4:'handleError' if '::map_err::' in compile_script[4][-1] else 'other'},
                2,{5:'[]'}),
            resolve=project(finish,{12:'empty',18:'found'},{
                17:'search' if '::find::' in finish[17][-1] else 'other',
                27:'missing' if 'ParseError::MissingLabel(' in finish[27][0] else 'other'},
                10,{28:'[.useTarget]'}),
            reject=project(report,{0:1},{
                9:'stderr' if 'write_fd(const 2_i32, move _6)' in report[9][-1] else 'other'},
                0,{2:'[.other]',3:'[.other]',
                   12:'[.exitFour]' if 'exit(const 4_i32)' in report[12][-1] else '[.other]'}))

    missing = 'resolve false false = [.search,.missing]'
    failure = 'reject = [.stderr,.exitFour]'
    verify(arch,out,'SedBranch',code,hits,extract,'driver',(
        ('driver',329,'0: bb426','0: bb330','entry = [.compileScript]'),
        ('compile',3,'::and_then::','::map::','prepare = [.parse,.finishScript,.handleError]'),
        ('compile',4,'::map_err::','::map::','prepare = [.parse,.finishScript,.handleError]'),
        ('finish',12,'bb14','bb13',missing),
        ('finish',18,'bb19','bb20',missing),
        ('finish',18,'bb20','bb19','resolve false true = [.search,.useTarget]'),
        ('finish',(27,0),'MissingLabel','Bad',missing),
        ('report',0,'1: bb4','1: bb3',failure),
        ('report',9,'2_i32','1_i32',failure),
        ('report',12,'4_i32','0_i32',failure)))
