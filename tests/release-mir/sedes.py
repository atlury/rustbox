"""Release graphs for regular expression selection and occurrence caching."""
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
        ("regex::Occ", "ver hi grown e"),
        ("regex::OccE", "stamp upto n pos"),
    ):
        check(table[ty] == [["named "+fields]], ty)
    check(table["regex::It"] == [["Byte","0","tuple 0"], ["Loop","1","tuple 0"], ["Other","2","unit"]], "literal tags")
    check(tables[paths["rustbox_grep"].stem]["Pattern"] == [["Fixed","0","tuple 0"], ["Re","1","tuple 0"]], "grep tags")
    pending, hits = {}, {}
    for item in (here/"Regex.mir.in").read_text().strip().split("\n\n"):
        name, rest = item.split(" ", 1)
        sig, expected = rest.split("\n", 1)
        pending[sig] = name, expected
    for crate, path in paths.items():
        text = path.read_text()
        if crate == "rustbox_sedes":
            for k, bit in (("ANCHOR",1), ("WORD",2)):
                check(text.count(f"const SH_{k}: u8 = const {bit}_u8;") == 1, k)
        for pos, sig, body in bodies(text):
            if sig in pending:
                name, expected = pending.pop(sig)
                check((name == "mergeable") == (crate == "rustbox_grep") and graph(body) == expected, sig)
                hits[path.name, text.count("\n",0,pos)+1, sig] = "sedes", name
    names = ["regexInit", "preSearch", "weight", "literalRun", "asByte", "occInit", "wrapEpoch", "occNext", "mergeable"]
    check(not pending and sorted(n for _, n in hits.values()) == sorted(names), "regex coverage")
    dest = out/(arch+"-sedes.lean")
    dest.write_text((here/"Regex.lean.in").read_text() +
                    "".join("#print axioms "+n+"\n" for n in names)+"end Checked\n")
    check_lean(dest,names)
    print(arch,len(hits),"regex selection and occurrence contracts")
    return hits
