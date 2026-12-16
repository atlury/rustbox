"""Exact command names, filename suffixes and magic prefixes in release MIR."""
import json
import re
from abi import graph
from dispatch import branches, trie
from values import bodies, check_lean, here


def magic(code):
    # A short input can skip a later check only if that check needs more bytes.
    table = []
    def walk(i, width, key, miss):
        if len(key) == width:
            table.append((list(key),i))
            return
        for b,j in branches(code.pop(i),f"copy (*_1)[{len(key)} of {width}]",miss):
            walk(j,width,key+bytes([b]),miss)
    for start,guard,width,short,miss in [(0,6,2,22,2),(2,2,6,4,4),(4,4,3,22,12),(12,3,4,22,22)]:
        line = code.pop(start)
        prefix = ("_5 = PtrMetadata(copy _1); " if start==0 else "") + (
            f"_{guard} = Ge(copy _5, const {width}_usize); switchInt(move _{guard}) -> [0: bb{short}, otherwise: bb")
        if not line.startswith(prefix) or not re.fullmatch(r"\d+\];",line[len(prefix):]):
            raise ValueError(line)
        walk(int(line[len(prefix):-2]),width,b"",miss)
    return "["+",".join(f"({k},{v})" for k,v in table)+"]"


def routes(key,code):
    if key=="magic":
        return magic(code)
    def names(roots,miss=1,reg="_1",end=None,gate=False):
        return trie(code,roots,reg,miss,end,gate)
    if key=="archive":
        groups = [names([2]),names([7,13])]
    elif key=="modules":
        arg = "(*_2)[0 of 1]"
        groups = [names([1],73,arg,74),names([74,20],10,arg,gate=("_7",23,24)),
                  names([26,39,49,58],27)]
    elif key=="suffix":
        groups = [names([3,8,20],4,"_2")]
    else:
        extra = {"hashes":[11,18,26],"checksums":[11,18,26],"listing":[5],
                 "console":[10],"uuid":[10],"environment":[8]}
        groups = [names([0]+extra.get(key,[]))]
    def table(entries):
        return "["+",".join(f"({json.dumps(k)},{v})" for k,v in sorted(entries.items()))+"]"
    return ", ".join(map(table,groups))


def auxiliary(crate,text):
    def constant(name):
        body, = re.findall("^const "+re.escape(name)+r" = \{\n(.*?)^}",text,re.M|re.S)
        return body
    if crate=="rustbox_compression":
        value = " ".join(constant("LEGACY: [u8; 4]").split())
        if value != ("let mut _0: [u8; 4]; bb0: { ConstEvalCounter; _0 = core::num::<impl u32>::"
                     f"to_le_bytes(const {0x184c2102}_u32) -> [return: bb1, unwind: bb2]; }}"
                     " bb1: { return; } bb2 (cleanup): { resume; }"):
            raise ValueError(value)
        if graph(constant("detect::promoted[0]: &[u8; 4]")) != "_1 = const LEGACY; _0 = &_1; return;":
            raise ValueError("legacy magic")
        (sig,body), = [(s,b) for _,s,b in bodies(text) if s.startswith("fn by_name::{closure#0}(")]
        if graph(body) != "_3 = copy (*_2); _0 = Eq(copy _3, const 46_u8); return;":
            raise ValueError(sig)
    if crate=="rustbox_primitives":
        if graph(constant("extras::run::promoted[0]: &&[u8; 4]")) != '_1 = const b"ncal"; _0 = &_1; return;':
            raise ValueError("calendar")


def validate(arch,files,out):
    hits, tables, expected = {}, {}, {}
    for entry in (here/"Selectors.mir.in").read_text().strip().split("\n\n"):
        head,rest = entry.split("\n",1)
        crate,key,sig = head.split(" ",2)
        expected.setdefault("rustbox_"+crate,{})[sig] = key,rest
    for crate,items in expected.items():
        sources = ((p,p.read_text()) for p in files if p.name.startswith(crate+"-"))
        (path,text), = [(p,t) for p,t in sources if next(iter(items)) in t]
        auxiliary(crate,text)
        for pos,sig,body in bodies(text):
            if sig not in items:
                continue
            key,rest = items[sig]
            code = dict(enumerate(graph(body).splitlines()))
            tables[key] = routes(key,code)
            if rest != "\n".join(f"{i} {r}" for i,r in code.items()):
                raise ValueError(sig)
            hits[path.name,text.count("\n",0,pos)+1,sig] = "name_selectors",key
    if len(hits)!=13 or len(tables)!=13:
        raise ValueError(tables.keys())
    lean = (here/"Selectors.lean.in").read_text()
    dest = out/(arch+"-name-selectors.lean")
    dest.write_text(re.sub(r"@(\w+)@",lambda m: tables[m[1]],lean))
    check_lean(dest,["magic","suffix","archive","modules","mode","hashes","checksums","encode",
                     "label","listing","environment","console","uuid","shortInput","hashDefault","encodingDefault"])
    print(arch,len(hits),"format and command selectors")
    return hits
