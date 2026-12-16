"""Recover exact byte strings from the length-dispatched MIR tries."""
import re
from abi import graph
from values import bodies, check_lean, here


def branches(row, value, miss):
    m = re.fullmatch(r"switchInt\("+re.escape(value)+r"\) -> \[((?:\d+: bb\d+, )+)otherwise: bb(\d+)\];",row)
    if not m or int(m[2]) != miss:
        raise ValueError(row)
    pairs = re.findall(r"(\d+): bb(\d+)",m[1])
    if len(set(k for k,_ in pairs)) != len(pairs):
        raise ValueError(row)
    return [(int(k),int(i)) for k,i in pairs]


def trie(code, roots, source, miss, end=None, gate=False):
    # pop rejects shared prefixes reached with two different input states,
    # backward edges and cycles. Every load must be dominated by its length test.
    leaves = {}
    direct = source.startswith("_")
    stable = direct or source.startswith("((")
    def load(i, prior):
        row = code.pop(i)
        if direct:
            return source,row
        if prior and stable:
            return prior, row
        m = re.fullmatch(r"(_\d+) = no_retag copy "+re.escape(source)+r"; (.*)",row)
        if not m:
            raise ValueError((i,row))
        return m[1],m[2]

    def walk(i, reg, n, prefix):
        if len(prefix)==n:
            leaves[prefix.decode("ascii")] = i
            return
        base, row = load(i,reg)
        value = f'(*{base})[{len(prefix)} of {n}]'
        if row.startswith("switchInt"):
            for byte,dst in branches(row,"copy "+value,miss):
                walk(dst,reg,n,prefix+bytes([byte]))
            return
        m = re.fullmatch(r'(_\d+) = no_retag copy '+re.escape(value)+
                         r'; (_\d+) = Eq\(copy \1, const (\d+)_u8\); (.*)',row)
        if not m or len(prefix)+1 != n:
            raise ValueError((i,row))
        if gate:
            flag,join,dst = gate
            if m[2] != flag or m[4] != f"goto -> bb{join};":
                raise ValueError(row)
        else:
            k, = re.findall(r'otherwise: bb(\d+)',m[4])
            dst = int(k)
            if branches(m[4],"move "+m[2],dst) != [(0,end)]:
                raise ValueError(row)
        walk(dst,reg,n,prefix+bytes([int(m[3])]))

    base = length = None
    seen = set()
    for i,alt in zip(roots,roots[1:]+[miss]):
        if base and stable:
            row = code.pop(i)
        else:
            base,row = load(i,None)
            m = re.fullmatch(r'(_\d+) = PtrMetadata\(copy '+base+r'\); (.*)',row)
            if not m:
                raise ValueError(row)
            length,row = m.groups()
        (n,j), = branches(row,"copy "+length,alt)
        if not 0<n<=9 or n in seen:
            raise ValueError(row)
        seen.add(n)
        walk(j,base,n,b"")
    return leaves


def recover(elf,code):
    if elf:
        names = trie(code,[17,22,32,52,57,64],"(*_16)",18)
        handlers = trie(code,[129,134,141,161,167,177],"(*_16)",130)
        opts = [trie(code,[i],"(*_17)[0 of 1]",miss,end)
                for i,miss,end in [(82,81,91),(93,92,103),(106,198,199),(113,112,129)]]
        return [names,handlers,*opts]
    name = "((_3 as Some).0: &[u8])"
    return [trie(code,[5,9,14,28],name,4,gate=("_8",31,32)),
            trie(code,[57,60,66,88],name,56),trie(code,[34,44],"(*_11)[0 of 1]",55)]


def validate(arch,files,out):
    import json
    hits, tables = {}, []
    parts = (here/"Dispatch.mir.in").read_text().strip().split("\n\n")
    for elf, crate in enumerate(("sed","rustbox_elf")):
        sig, rest = parts[elf].split("\n",1)
        path, = [f for f in files if f.name.startswith(crate+"-")]
        text = path.read_text()
        (pos,body), = [(p,b) for p,s,b in bodies(text) if s==sig]
        code = dict(enumerate(graph(body).splitlines()))
        if len(code) != (204 if elf else 131):
            raise ValueError(sig)
        for entries in recover(elf,code):
            tables.append("["+",".join(f'({json.dumps(k)},{v})' for k,v in sorted(entries.items()))+"]")
        if rest != "\n".join(f"{i} {r}" for i,r in code.items()):
            raise ValueError((sig,"dispatch graph"))
        if elf:
            for i,s in enumerate(("readelf","readelf","rustbox-elf")):
                pattern = rf"^const dispatch::promoted\[{i}\]: &&\[u8; {len(s)}\] = \{{\n(.*?)^}}"
                init, = re.findall(pattern,text,re.M|re.S)
                if graph(init) != f'_1 = const b"{s}"; _0 = &_1; return;':
                    raise ValueError(s)
        hits[path.name,text.count("\n",0,pos)+1,sig] = "dispatch","elf" if elf else "text"
    lean = (here/"Dispatch.lean.in").read_text()
    dest = out/(arch+"-dispatch.lean")
    dest.write_text(re.sub(r"@(\d)@",lambda m: tables[int(m[1])],lean))
    check_lean(dest,["text","elf","singleton","selectArgs","writes"])
    print(arch,len(hits),"multicall dispatchers, nine byte tries")
    return hits
