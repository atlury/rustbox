"""Link account records and user/group selection to the checked decimal parsers."""
import re
from abi import capture, graph
from sys_calls import check
from values import bodies, check_lean, declarations, here

site = r"\{closure@[^}]+\}"
callbacks = {
    "passwd_entry": [10], "group": [10], "parse_group_head": [58],
    "lookup_group_by_gid": ["_0 = copy (_2.0: &[u8]); return;"],
    "lookup_group_by_name": ["_0 = copy (_2.1: u32); return;"],
    "user_groups_from_etc_group": [10, 44,
        "_3 = &_2; _4 = no_retag copy ((*_1).0: &&[u8]); _0 = <&[u8] as PartialEq>::eq(move _3, move _4)"
        " -> [return: bb1, unwind unreachable];\nreturn;"],
    "resolve_gid": ["_2 = no_retag copy (_1.0: &[u8]); _0 = parse_id(move _2)"
                    " -> [return: bb1, unwind unreachable];\nreturn;"],
    "format_uid_display": [None, None], "format_gid_display": [None],
}


def validate(arch, files, out):
    tables = declarations(out/(arch+".types"))
    core, = [p for p in files if p.name.startswith("rustbox_primitive_core-")]
    tab = tables[core.stem]
    check(tab["passwd::Key"] == [["Name","0","tuple 0"],["Id","1","tuple 0"]], "lookup key")
    check(tab["passwd::PasswdRecord"] == [["named name uid gid gecos dir shell"]], "account fields")
    expected, hits, params = {}, {}, {}
    for item in (here/"Accounts.mir.in").read_text().strip().split("\n\n"):
        head, code = item.split("\n",1)
        claim, sig = head.split(" ",1)
        expected[sig.split("(")[0]] = claim,sig,code
    claims = []
    for path in [core, *(p for p in files if p.name.startswith("rustbox_primitives-"))]:
        text = path.read_text()
        entries = list(bodies(text))
        for pos, sig, body in entries:
            name = sig.split("(")[0]
            if name not in expected:
                continue
            claim, head, code = expected.pop(name)
            check(re.sub(site,"C0",sig)==head,sig)
            raw = graph(body)
            for i, want in enumerate(callbacks.get(name[3:],())):
                cb = name+"::{closure#"+str(i)+"}("
                (decl, inner), = [(s,b) for _,s,b in entries if s.startswith(cb)]
                label, = re.findall(site,decl)
                check(label in raw,decl)
                raw = raw.replace(label,"C"+str(i))
                if isinstance(want,int):
                    want = f"_3 = copy (*_2); _0 = Eq(copy _3, const {want}_u8); return;"
                check(want is None or graph(inner)==want,decl)
            fields = capture(code,raw)
            check(fields is not None and not params.keys() & fields.keys(),sig)
            params.update(fields)
            if claim not in claims:
                claims.append(claim)
            hits[path.name,text.count("\n",0,pos)+1,sig] = "accounts",claim
    check(not expected and len(hits)==18,expected.keys())
    source = (here/"parse_ops.lean.in").read_text()
    source += re.sub(r"@(\w+)@",lambda m:params.pop(m[1]),(here/"Accounts.lean.in").read_text())
    check(not params,params)
    proof = out/(arch+"-accounts.lean")
    proof.write_text(source + "".join(f"#print axioms {n}\n" for n in claims) + "end Checked\n")
    check_lean(proof,claims)
    print(arch,len(hits),"account selection and group membership checks")
    return hits
