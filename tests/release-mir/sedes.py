"""Release graphs for regular expression trees, selection and occurrence caching."""
from pathlib import Path
from abi import graph
from values import bodies, declarations, check_lean
from sys_calls import check

here = Path(__file__).parent


def validate(arch, files, out):
    tables = declarations(out/(arch+".types"))
    paths = {}
    for crate in ("rustbox_sedes", "rustbox_grep"):
        paths[crate], = [p for p in files if p.name.startswith(crate+"-")]
    table = tables[paths["rustbox_sedes"].stem]
    for ty, fields in (
        ("parse::Parsed", "ast nsub has_backref nullable_loop nodes shape"),
        ("regex::Regex", "pre_len pre pre_whole all_lit has_inner in_wait np_from np_epoch np_upto en_epoch "
                         "asserts eng glushkov inner nsub ast multiline icase has_backref capture_bt made"),
        ("regex::Engine", "has_backref capture_bt nsub fwd nfa back relaxed bt posbuf first leave minlen wstack wtrail wait backoff sv keep"),
        ("dfa::Fwd", "trans w cap idle edge waiting init_cache skip wshift lit lit_state unanchored tailnode states map tables stamp tstamp gen stack"),
        ("dfa::Back", "w trans cid states map closures init_cache cmap stamp gen stack"),
        ("nfa::B", "st sets has_assert has_word loop_groups"),
        ("nfa::Nfa", "ncls start only_at_zero has_assert has_word multiline icase cls ctx_of_cls st sets nsub "
                     "preds_eps preds_byte rep loop_groups group_descendants"),
        ("regex::Inner", "finder jump epoch from at backoff"),
        ("regex::Jump", "start set"),
        ("regex::Glushkov64", "nullable first last char_mask follow"),
        ("regex::Saved", "epoch len from gstart s gknown"),
        ("regex::Frame", "node mark lo hi"),
        ("regex::Bt", "nfa buf n best_end bound bool_mode capture_mode done memo steps id loop_depth st"),
        ("regex::BtLoop", "kind b set rkind rb rset head nk nb"),
        ("regex::Leave", "kind overlap b min_out"),
        ("regex::BtState", "memo intern next_id cover lim base paid forks room0 key_mask heads ahead far far_from far_at "
                           "lv_wait lv_backoff ahead_from ahead_at regs best trail trail_id trail_g first loops needle "
                           "found tw_wait tw_backoff tw_need tw_streak"),
        ("regex::Occ", "ver hi grown e"),
        ("regex::OccE", "stamp upto n pos"),
    ):
        check(table[ty] == [["named "+fields]], ty)
    check(table["regex::It"] == [["Byte","0","tuple 0"], ["Loop","1","tuple 0"], ["Other","2","unit"]], "literal tags")
    check(tables[paths["rustbox_grep"].stem]["Pattern"] == [["Fixed","0","tuple 0"], ["Re","1","tuple 0"]], "grep tags")
    variants = ("Empty Set Lit Cat Alt Star Group Assert Backref".split(),
                "Bol Eol BufFirst BufLast NoWordBefore NoWordAfter WordFirst WordLast InsideWord InsideNotWord".split())
    variants += ("Unknown No One Two Three Table".split(), "Byte Split Eps Assert Open Close Backref Match".split())
    types = ("parse::Ast", "parse::Assert", "dfa::Skip", "nfa::St")
    for ty, tags, counts in zip(types, variants, ("011221311", "0000000000", "001231", "22122320")):
        expected = [[tag, str(i), ("unit", "tuple 0", "tuple 0 1", "tuple 0 1 2")[int(n)]]
                    for i, (tag,n) in enumerate(zip(tags,counts))]
        check(table[ty] == expected, ty)
    check(table["regex::Mode"] == [["Bool","0","unit"], ["Span","1","unit"], ["Caps","2","unit"]], "mode")
    pending, hits = {}, {}
    for part in ("Regex","RegexTree","RegexPaths","LazyDfa","Thompson","Position","Backtrack","Span"):
        for item in (here/(part+".mir.in")).read_text().strip().split("\n\n"):
            name, rest = item.split(" ", 1)
            sig, expected = rest.split("\n", 1)
            pending[sig] = name, expected
    for crate, path in paths.items():
        text = path.read_text()
        if crate == "rustbox_sedes":
            for k, bit in (("ANCHOR",1), ("WORD",2)):
                check(text.count(f"const SH_{k}: u8 = const {bit}_u8;") == 1, k)
            engine = "regex.rs:1296:1: 1296:12>::"
            modes = (("exec","Caps Caps Caps Span Bool Caps"), ("run_bt","Caps Bool"), ("run_bt_zero","Caps Bool"))
            promoted = [(engine+fn+f"::promoted[{i}]: &Mode =", f"_1 = Mode::{mode}; _0 = &_1;")
                        for fn, tags in modes for i, mode in enumerate(tags.split())]
            for key, val in (
                *promoted,
                ("::exec_found::promoted[0]: &Mode =", "_1 = Mode::Bool; _0 = &_1;"),
                ("::exec_found::promoted[1]: &Mode =", "_1 = Mode::Bool; _0 = &_1;"),
                ("const SEP: u32 =", "_0 = const core::num::<impl u32>::MAX;"),
                ("::new::{closure#0}::promoted[0]: &[u64; 4] =",
                 "_1 = [const core::num::<impl u64>::MAX; 4]; _0 = &_1;"),
                ("::compute::promoted[0]: &core::option::Option<&u32> =",
                 "_4 = const dfa::SEP; _3 = &_4; _2 = &(*_3); _1 = core::option::Option::<&u32>::Some(move _2); _0 = &_1;"),
            ):
                _, value = text.split(key+" {")
                code = value.split("bb0: {",1)[1].split("\n}",1)[0]
                check(" ".join(code.split()) == val+" return; }", key)
        for pos, sig, body in bodies(text):
            if sig in pending:
                name, expected = pending.pop(sig)
                check((name == "mergeable") == (crate == "rustbox_grep") and graph(body) == expected, sig)
                hits[path.name, text.count("\n",0,pos)+1, sig] = "sedes", name
    names = ["regexInit", "preSearch", "weight", "literalRun", "asByte", "occInit", "wrapEpoch", "occNext", "mergeable"]
    names += ["startZero", "shapeMask", "nullableLoop", "atEnd", "literal", "hasAssert", "ungroup", "lookup", "strip"]
    names += ["joined","endings","flatten"]
    dfa = ["skipSet","forward","tailPath","tailBit","restart","intern","initial","litState","stay","leave",
           "idle","waiting","advance","resetBack","memoBack","initBack","retreat"]
    nfa = ["descendants","visit","build","partition","refineClass","context","predecessors"]
    position = ["found","inner","growth","starts","configure","unions","positions","reach","matchesPos","required","loosen"]
    bt = ["fixed","refMask","heads","loops","encoding","tables","firsts","lengths","leaves","btIntern","takeUp",
          "seen","full","undo","needle","canLeave","possible","window","jump","attempt","search","runLength"]
    span = ["execute","reverse","bounded","walk","zero","retry"]
    expected = names+dfa+nfa+position+bt+span
    check(not pending and len(set(expected)) == len(expected) and
          sorted(n for _, n in hits.values()) == sorted(expected), "regex coverage")
    for part, suffix, group in (("LazyDfa","lazy-dfa",dfa), ("Thompson","thompson",nfa),
                                ("Position","position",position), ("Backtrack","backtrack",bt),
                                ("Span","span",span)):
        dest = out/(arch+"-"+suffix+".lean")
        dest.write_text((here/(part+".lean.in")).read_text() +
                        "".join("#print axioms "+n+"\n" for n in group)+"end Checked\n")
        check_lean(dest,group)
    dest = out/(arch+"-sedes.lean")
    dest.write_text((here/"Regex.lean.in").read_text() +
                    (here/"RegexTree.lean.in").read_text().split("namespace Checked\n",1)[1] +
                    (here/"RegexPaths.lean.in").read_text() +
                    "".join("#print axioms "+n+"\n" for n in names)+"end Checked\n")
    check_lean(dest,names)
    print(arch,len(hits),"regex selection and occurrence contracts")
    return hits
