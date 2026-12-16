"""Link class names through closure identities to the byte proofs and bitmap update."""
from abi import graph
from dispatch import trie
from values import bodies, check_lean, here
import json
import re


def decode(code, predicates):
    leaves = trie(code,[0,44],"_1",1)
    names = {}
    for name,pc in leaves.items():
        m = re.fullmatch(r"_2 = const ZeroSized: (\{closure@[^}]+\}) as fn\(u8\) -> bool "
                         r"\(PointerCoercion\(ClosureFnPointer\(Safe\), Implicit\)\); goto -> bb63;",code.pop(pc))
        if not m:
            raise ValueError(name)
        names[name] = predicates[m[1]]
    if code != {1:"_0 = const Option::<fn(u8) -> bool>::None; goto -> bb64;",
                63:"_0 = Option::<fn(u8) -> bool>::Some(copy _2); goto -> bb64;",64:"return;"}:
        raise ValueError(code)
    return "["+",".join(f'({json.dumps(k)},{v})' for k,v in sorted(names.items()))+"]"


def validate(arch,files,out):
    hits, predicates = {}, {}
    pending = {}
    for item,claim in zip((here/"Classes.mir.in").read_text().strip().split("\n\n"),
                          ("optional","bitmap","members","preserves","glob")):
        sig,code = item.split("\n",1)
        pending[sig] = (code,claim)
    ascii_ops = "alphabetic uppercase lowercase digit alphanumeric punctuation".split()
    for crate in ("rustbox_primitive_core","rustbox_sedes"):
        path, = [p for p in files if p.name.startswith(crate+"-")]
        text = path.read_text()
        for pos,sig,body in bodies(text):
            if sig.startswith("fn posix_class::{"):
                m = re.fullmatch(r"fn posix_class::\{closure#(\d+)\}\(_1: &(\{closure@[^}]+\}), _2: u8\) -> bool \{",sig)
                index = int(m[1])
                predicates[m[2]] = index
                # The remaining five closures have exhaustive byte_rules contracts.
                if index < 6 or index == 11:
                    op = ascii_ops[index] if index<6 else "hexdigit"
                    if graph(body) != (f"_3 = &_2; _0 = core::num::<impl u8>::is_ascii_{op}(move _3)"
                                       " -> [return: bb1, unwind unreachable];\nreturn;"):
                        raise ValueError(sig)
                continue
            if sig == "fn posix_class(_1: &[u8]) -> Option<fn(u8) -> bool> {":
                raw = graph(body)
                claim = "classes"
            elif sig in pending:
                expected,claim = pending.pop(sig)
                if graph(body) != expected:
                    raise ValueError(sig)
            else:
                continue
            hits[path.name,text.count("\n",0,pos)+1,sig] = "classes",claim
    if len(hits) != 6 or pending or sorted(predicates.values()) != list(range(12)):
        raise ValueError(hits)
    table = decode(dict(enumerate(raw.splitlines())), predicates)
    dest = out/(arch+"-classes.lean")
    dest.write_text((here/"Classes.lean.in").read_text().replace("@MAP@",table))
    check_lean(dest,["index","preserves","members","bitmap","optional","glob","classes"])
    print(arch,len(hits),"shared class operations, twelve predicate links")
    return hits
